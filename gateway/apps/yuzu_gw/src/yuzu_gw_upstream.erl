%%%-------------------------------------------------------------------
%%% @doc gRPC client to the C++ yuzu-server (control plane).
%%%
%%% Proxies Register, Inventory, and stream status notifications
%%% to the upstream server.
%%%
%%% Proxied calls (ProxyRegister, ProxyInventory; #5695):
%%%   They do not run in this process. proxy_register/2 and proxy_inventory/2
%%%   run the RPC in the CALLING process (the gRPC request's own runner), after
%%%   a permit from yuzu_gw_upstream_regulator (bounded pools, a bounded wait
%%%   queue, each waiter with its own deadline; see that module for the numbers
%%%   and why), so one slow call no longer holds up every other one and a
%%%   caller that gave up makes no call. The caller reads the breaker state from
%%%   the lock-free cell before it asks and again after it is granted, sends the
%%%   upstream deadline as grpc-timeout (what is left of its own deadline, at
%%%   most upstream_rpc_timeout_ms), and hands the result to this process by
%%%   cast ({rpc_result, Gen, Result}), tagged with the breaker generation it
%%%   read: this process owns the breaker and moves it only for a result of the
%%%   current generation, never while open. In half_open every proxied call may
%%%   go (as before); the first result decides.
%%%   A call gun refuses locally with too_many_streams (the connection is at
%%%   the server's SETTINGS_MAX_CONCURRENT_STREAMS, RFC 9113 5.1.2; nothing was
%%%   sent) is local backpressure, not a failure of the upstream: the result is
%%%   not cast, the permit is handed back, and after a short pause (10 ms,
%%%   doubling to 100 ms) the caller asks for a permit again, waiting in the
%%%   regulator's queue, until its deadline (answered `deadline', so
%%%   UNAVAILABLE). Registration replays do the same. The regulator sizes the
%%%   permits from the limit the server declared (see
%%%   yuzu_gw_upstream_regulator), so this happens only when a lowered limit
%%%   races a grant, or when the other lanes need more than the server allows.
%%%   A call that times out because its caller's own deadline left it less than
%%%   a full call's time (full_call_ms/0) says as little about the upstream: it
%%%   reaches the breaker as `caller_deadline', neither a failure nor a success.
%%%   In a burst of registrations the last of the queue are called with little
%%%   time left; five of them in a row opened the breaker on a healthy server and
%%%   refused every agent for 10 s. A hung server still opens it, through the
%%%   calls that had their full time. Every other failure counts, however short
%%%   the call.
%%%   The other lanes (stream-status notifications, Guardian forwards, the
%%%   heartbeat flush) have no permit queue to wait in: for them it is a failed
%%%   send like any other, and a notification's counts against the breaker
%%%   (which is what stops its retries). Their 61 streams are kept out of the
%%%   permits (reserved_streams/0), so they meet the limit only when the server
%%%   allows fewer than that, which the regulator logs as a warning.
%%%
%%% Guardian forwards: the hold.
%%%   A Guardian drift event is held, not dropped. forward_guardian_message/2
%%%   admits the frame to yuzu_gw_guardian_store (an ETS table the SUPERVISOR owns,
%%%   so a restart of this process loses none) and casts {guardian_wake, Seq,
%%%   AgentId}; the frame is never in this process's mailbox or crash report. This
%%%   process keeps only the index (yuzu_gw_guardian_queue: ids, per-agent FIFO, one
%%%   send in flight per agent, round robin, backoff). settle/1 drains it: while
%%%   fewer workers are in flight than the drain window, the gate allows it and the
%%%   next entry is not expired, it takes the entry from the table and starts a
%%%   worker. The gate allows a send when the aggregate breaker is closed or
%%%   half_open, never while it is open (guardian_gate/1).
%%%   A send is planned like every upstream call (do_rpc/6), with probe false and
%%%   failover none: it goes to an endpoint whose breaker is closed and is never
%%%   retried on another (the hold retries). Its result comes back as
%%%   {guardian_result, Pid, Result, Info} and is first charged to the breaker of the
%%%   endpoint it went to (charge_info/4, the machinery every other call uses; never
%%%   a second breaker), so a dead endpoint opens its own breaker after the
%%%   threshold and no later send goes there. Only what says the ENDPOINT is
%%%   unhealthy is charged (guardian_breaker_result/2): a success, no connection, a
%%%   lost connection, a client exception, and a timeout of an entry's first send. An
%%%   answered gRPC status of any kind (a notification charges those; a Guardian
%%%   forward does not, as one agent's frame must not open the breaker every call
%%%   shares), acknowledged=false, a stream limit refusal and a repeated timeout of
%%%   the same entry leave it as it is (a half_open probe's timeout is always charged,
%%%   whatever the entry's history: the probe must decide its endpoint). Half_open, the
%%%   window is ONE (guardian_window/1): with one endpoint the send passes as every
%%%   call does and decides nothing (the fence needs the endpoint closed); with
%%%   several endpoints and none closed, the send is the probe of one half_open
%%%   endpoint (guardian_ticket/1: its token is taken before the index is touched and
%%%   kept in the worker's record), charged under the half_open fence, so the hold
%%%   drains even with upstream_idle_probe false. The result then decides the entry's
%%%   fate:
%%%     OK with acknowledged=true                           delivered, deleted
%%%     OK with acknowledged=false, or the field absent     held again; counted
%%%       (the decoder reads an absent field as false, so only a test double can
%%%       reach the classifier with no field; every server success path must set it)
%%%     INVALID_ARGUMENT (status 3) or a local encode
%%%       error                                             lost, reason rejected
%%%       (ONLY these: see "The server contract (PR 3)" below)
%%%     transport failure (refused, lost connection,
%%%       stream limit, UNAVAILABLE, RESOURCE_EXHAUSTED)    held again; TTL only
%%%     a timeout (DEADLINE_EXCEEDED), or an answered
%%%       error (INTERNAL, UNKNOWN, and NOT_FOUND, ALREADY_EXISTS, FAILED_PRECONDITION and
%%%       OUT_OF_RANGE, which this call is never to answer),
%%%       or acknowledged=false                             held again; after 8 such
%%%       tries returned (attempts, or poison, see below); a try counts only while some upstream call (a heartbeat,
%%%       a notify, a registration or a forward) succeeded in the last 30 s AND either
%%%       another agent's forward was delivered after this entry's first failed try or
%%%       no other agent has a failing head; otherwise TTL only
%%%     worker died without a result                        held again once, then
%%%       returned (crashed); a restart of this process counts an entry that was in
%%%       flight as the same kind of end
%%%     worker past its deadline (upstream_rpc_timeout_ms   killed, held again as a
%%%       plus a 2 s margin, kept by a timer here)            timeout (no breaker is
%%%                                                           charged: no endpoint known)
%%%   Every worker is linked to this process, so none outlives it: a kill of this
%%%   process takes them down, and a restart then recovers their entries.
%%%
%%% The server contract (PR 3), which this classifier leans on (docs/yuzu-guardian-design-v1.1.md 7.4):
%%%   1. A failure that might pass later (a pool timeout, the database down, a lock) is answered
%%%      `acknowledged = false'. The gateway retries, then returns the report.
%%%   2. A report the server can never store (a NUL in a text field, a malformed event) is
%%%      answered INVALID_ARGUMENT, and the server counts it. The gateway counts lost{rejected}.
%%%      This is the one terminal for a truly bad report, and it is the server's statement, not
%%%      the gateway's guess.
%%%   3. A redelivered duplicate is acknowledged. Never ALREADY_EXISTS.
%%%   4. NOT_FOUND, FAILED_PRECONDITION, ALREADY_EXISTS and OUT_OF_RANGE are never answered on
%%%      this call.
%%%   Because of 4 the gateway retires ONLY on INVALID_ARGUMENT and on a local encode error: a
%%%   server mistake on line 4 is a counted retry, so it returns the report instead of losing it.
%%%   The breaker's own five-status macro (?IS_REQUEST_FAULT) is a different question (does this
%%%   answer say the endpoint is unhealthy?) and is unchanged. A change to the set is pinned by
%%%   classification_of_every_status in the forward tests.
%%%   An entry older than guardian_hold_ttl_ms ends as returned (ttl), at dequeue and by
%%%   a sweep (which skips an entry still in flight, and goes on past it), so an
%%%   outage does not keep the table full of expired events. The once a second tick
%%%   starts the sweep; it works in time slices (about 5 ms each) and, while expired
%%%   entries remain, sends itself a continue message between slices, so a burst of
%%%   expired entries clears at once and not at a fixed rate, and the notify,
%%%   heartbeat and other messages queued behind the slice are handled between slices.
%%%   The drain window starts at guardian_forward_max_inflight (50, never
%%%   above the compile-time cap), is halved when the server answers
%%%   acknowledged=false or a send times out, and grows by one per delivered result,
%%%   so a retry burst does not hold the server's connection pool saturated. A
%%%   timeout that is one endpoint's (several endpoints, another one closed with no
%%%   failure on it) does not halve it: that endpoint's breaker owns it.
%%%   Counters: every end other than delivery is a give-up, counted by
%%%   yuzu_gw_guardian:give_up/2 on the counter its reason has in the give-up table
%%%   (yuzu_gw_guardian): `returned' (ttl, attempts, poison, crashed, and the
%%%   refusals queue_full, bytes_full, agent_full, peer_full: handed back to the agent, which
%%%   sends it again only if it keeps its own copy) or `lost' (rejected, too_large, unavailable,
%%%   and no_custody, no_custody_refused for an agent that proved it keeps no copy). accepted
%%%   (admitted) = delivered + held + the give-ups after acceptance (ttl, attempts, poison,
%%%   crashed returned; rejected, no_custody lost). A refused admission
%%%   (queue_full, bytes_full, agent_full, peer_full, too_large, unavailable, no_custody_refused)
%%%   is counted too but was never accepted.
%%%   `poison' is the retirement label of an entry the fleet shows to be the problem (see
%%%   guardian_retry/8); it is the gateway's inference, so it is returned and owed, never lost.
%%%   init/1 rebuilds the index from the table (recovery): an entry that was in
%%%   flight comes back with its stored attempts raised by one. The table dies with
%%%   the node, which also breaks every agent stream.
%%%
%%% Stream status notifications are held, not dropped (#4632):
%%%   A notification is stored in a bounded pending store
%%%   (yuzu_gw_notify_queue) and a drain step sends held entries first in first
%%%   out, at most ?MAX_NOTIFY_INFLIGHT (10) at a time, each on its own
%%%   monitored worker so the gen_server never blocks on one. Entries are held,
%%%   not dropped, while the in-flight limit is reached and while the circuit
%%%   breaker is open or half_open. The store key is {AgentId, SessionId,
%%%   StreamHomeId}: a newer event for a held key replaces the held one (it
%%%   keeps its place in the queue; counted as notify_coalesced; the one
%%%   exception is the key of a half_open probe in flight, which is no longer
%%%   held: a newer event for it is held at the tail of the queue), so a
%%%   CONNECTED followed by a DISCONNECTED for one session sends only the
%%%   DISCONNECTED, while two sessions of one agent are both kept. The cap
%%%   notify_pending_max counts keys, not agents (default: three per connection
%%%   the agent listeners admit, at least 15,000; see
%%%   default_notify_pending_max/0), and every send in flight still counts
%%%   toward it (its event comes back if the send fails; a new key is admitted
%%%   only while the held keys plus the sends in flight stay below the cap). When
%%%   full (#5695): a DISCONNECTED evicts the oldest held CONNECTED (counted
%%%   notify_lost{connected,evicted}), and a lost CONNECTED (evicted, or refused
%%%   at a full store) arms a full registration replay that runs once the breaker
%%%   is closed and the store has drained below half, so every agent re-sends
%%%   its CONNECTED (the heartbeat verdict does NOT put a lost CONNECTED right:
%%%   the server already knows the session, so it never lists it as unknown); a
%%%   DISCONNECTED over a store full of DISCONNECTED is lost (the server keeps
%%%   that session until the agent registers again), counted as
%%%   notify_lost{disconnected,at_capacity} and in notify_dropped. A send that
%%%   fails is held again at the head and retried (notify_requeued), in any
%%%   breaker state; while closed each failure counts against the breaker, so a
%%%   failing server gets at most the threshold of retries before it opens. A
%%%   request fault or encode failure is retired (notify_lost rejected), a
%%%   worker that dies without a result is lost (crashed). An event whose key
%%%   has a send in flight waits for it (head of line), so two events of one key
%%%   never reach the server out of order.
%%%   The store is volatile: it is lost when this process stops or restarts.
%%%   The cap bounds the retained keys only; it is not a memory ceiling.
%%%   The half_open probe has a deadline owned by this process,
%%%   notify_probe_timeout_ms (default 15000, valid 100 to 300000): a probe worker
%%%   that has not reported by then is killed and the probe fails like any failed
%%%   probe (the event is given back, the breaker reopens with the longer backoff,
%%%   the next half_open cycle sends a new probe). The vendored client's own
%%%   bounds (connect, handshake, response) are library defaults an endpoint
%%%   setting can remove; this deadline does not depend on them. It covers the
%%%   probe only; a proxied call is bounded by its caller's deadline and a
%%%   replay by upstream_rpc_timeout_ms.
%%%
%%% Standing invariant (#4632): the head held notification is the breaker probe.
%%%   A notification that fails deterministically for its own payload would block
%%%   the whole queue: it fails every probe, the breaker reopens with a longer
%%%   backoff, and it goes back to the head. So every payload field an agent
%%%   controls must be made safe at admission (yuzu_gw_peer_addr, applied in the
%%%   notify_stream_status cast handler and where the Register call reads the
%%%   :authority header). The peer address is the only such field the gateway
%%%   sanitises: the agent id is bounded (1 to 256 bytes) at the gateway edge by
%%%   yuzu_gw_agent_service:register/2 with the same condition the server applies,
%%%   the session id is minted by the server, the rest is gateway
%%%   configuration (cluster_id is converted to UTF-8 at boot).
%%%   The general rule behind it: a LOCAL encode exception (the request could not
%%%   be encoded, so it never left the gateway) says nothing about the upstream,
%%%   so it never feeds the circuit breaker, as neither a success nor a failure.
%%%   do_rpc returns it as {local_error, {Class, Why}}, a shape no server answer
%%%   can take. A held notification that is the probe and fails that way can
%%%   never encode, so it is evicted with a warning (not requeued) and the next
%%%   head is probed at once; every other failure still requeues it.
%%%   The same rule covers a server ANSWER that is about the request, not about
%%%   the upstream (INVALID_ARGUMENT, NOT_FOUND, ALREADY_EXISTS,
%%%   FAILED_PRECONDITION, OUT_OF_RANGE: the gRPC statuses for a wrong request;
%%%   the server returns the first and the fourth on these RPCs today): on a
%%%   live call it neither fails nor recovers the breaker, because counting it
%%%   as a failure would open the breaker on a request that says nothing about
%%%   the upstream, and counting it as a recovery would reset real failures. A
%%%   probe answered that way is retired, not requeued (requeueing would be
%%%   answered the same way by every probe, for ever). The one exception is a registration REPLAY answered
%%%   FAILED_PRECONDITION: that is the server's authoritative answer that the
%%%   presented session was superseded, and do_replay_one counts it as a breaker
%%%   SUCCESS (record_result({ok, superseded}, State)), so a run of
%%%   stale replays after a reconnect storm cannot trip the breaker. A replay
%%%   answered with any other request-fault status stays neutral.
%%%   Every other status still counts as a failure: UNAVAILABLE, INTERNAL,
%%%   DEADLINE_EXCEEDED, UNKNOWN, PERMISSION_DENIED, UNAUTHENTICATED (except the
%%%   server's uniform re-registration refusal, matched on its exact message and
%%%   neutral like a request fault: it is one caller's refusal, WP01),
%%%   RESOURCE_EXHAUSTED (a server out of memory answers it), CANCELLED,
%%%   UNIMPLEMENTED, ABORTED and DATA_LOSS, and so does every transport error,
%%%   HTTP-level error and exception out of the client. A request over the
%%%   server's 4 MiB receive limit is refused here as a local encode failure
%%%   (never sent), instead of being answered RESOURCE_EXHAUSTED by the server.
%%%
%%% The half_open probe (#4632):
%%%   Held entries are not sent while the breaker is open. When it goes half_open
%%%   (and when work first arrives while it is half_open) the HEAD held entry is
%%%   sent as the probe (when nothing is held, a due resend of a notice the
%%%   server refused, see NOTIFY-ACK below), and the breaker is driven by its
%%%   result. Without it a
%%%   held entry could wait forever after the server recovered: a disconnected
%%%   session sends no heartbeat, and a known session needs no verdict. Only one
%%%   probe is out at a time, it counts in the ten worker budget, and while the
%%%   breaker is half_open nothing else drains while it is out (if a call path RPC
%%%   closes the breaker meanwhile, the closed drain runs as usual). The probe
%%%   worker sends its result to this process before it exits; the result
%%%   carries the breaker generation (cb_gen, bumped on every entry into
%%%   half_open) it was sent under.
%%%     - The event is retired on ok. On error it goes back to the head of the
%%%       store, unless a newer event for the same key was held meanwhile: that
%%%       one wins and the old one is dropped (counted as notify_coalesced). One
%%%       slot is held back from the cap while a probe is out, so that the
%%%       give-back always fits. On a local encode exception the event is evicted instead (a
%%%       warning names the agent and the reason), it is neither retired as sent
%%%       nor given back, and the breaker is not touched.
%%%     - The breaker is moved only when it is still half_open under the SAME
%%%       generation: ok closes it (nothing is replayed), error reopens it with
%%%       doubled backoff (a local encode exception does neither). In any other
%%%       state or generation the result does not
%%%       touch the breaker (a call path RPC may have closed or reopened it
%%%       meanwhile; a breaker that is open has no on_success or on_failure).
%%%     - A probe worker that dies without a result is an error (worker_down),
%%%       once: the record is cleared by whichever of result or 'DOWN' comes
%%%       first, and a result is always delivered before the 'DOWN' of its
%%%       sender.
%%%   Ordinary workers report too (notify_result): a result counts only
%%%   while the breaker is closed and in the generation the worker started
%%%   in; see the held-notice section above.
%%%
%%% Notices the server did not acknowledge (#5695, NOTIFY-ACK):
%%%   The server answers NotifyStreamStatus with gRPC OK and a StreamStatusAck;
%%%   `acknowledged = false' means it did NOT record the notice. The gateway
%%%   used to take every OK as delivered: a server that refused CONNECTED for a
%%%   minute left every agent that connected in that minute unknown to it for
%%%   good (the heartbeat verdict lists only sessions the server does not know,
%%%   and it knew these). Read from server/core/src/gateway_service_impl.cpp
%%%   (NotifyStreamStatus), every `false' answer and what it means (each logs a
%%%   WARN line on the server, quoted, and counts in
%%%   yuzu_server_gateway_route_desync_total under the reason named):
%%%     - CONNECTED, the route directory read failed and this replica holds no
%%%       matching local session ("CONNECTED for session ... refused -- the
%%%       directory read degraded and this replica holds no matching local
%%%       session", connected_unverified): TRANSIENT, the route store is
%%%       degraded; the same notice is accepted once it reads again.
%%%     - CONNECTED or DISCONNECTED, the session is in neither the directory nor
%%%       this replica's session map ("unknown session ... for agent ...",
%%%       unknown_session): DEFINITIVE for that session (a server that lost its
%%%       state, or never saw the registration). For a live CONNECTED the
%%%       heartbeat verdict names the session and the targeted replay
%%%       re-registers it, which re-announces under the same key.
%%%     - CONNECTED, the directory names another session ("... but the directory
%%%       names a different session -- rejecting") or the registry holds a newer
%%%       one ("... is no longer the currently-installed session -- rejecting the
%%%       publish"), stale_connected_session: DEFINITIVE, a newer registration
%%%       owns the agent, and this session normally ends at the gateway soon.
%%%     - CONNECTED, the session is bound to another cluster ("... claims
%%%       cluster_id ..., which differs from this agent's already-bound cluster
%%%       affinity -- REFUSING ...", cluster_affinity_violation): DEFINITIVE
%%%       until the configuration changes.
%%%     - CONNECTED, the presenting agent has no directory row and another
%%%       agent's row holds the session ("... presents session ... that another
%%%       agent's route already holds (#5683)", session_held_by_other_agent,
%%%       op announce_connected, plus a gateway.session_held_by_other_agent
%%%       audit row): DEFINITIVE while that row holds it. The ack carries no
%%%       reason (#6059), so this gateway resends it for as long as it holds
%%%       the session (the slow phase after 15 minutes), and the server logs
%%%       and audits each one.
%%%     - an event that is neither (never sent by this gateway).
%%%   A failed directory WRITE (announce_connected) is answered true today
%%%   (fail-open); a server change in review (#5961) answers it UNAVAILABLE,
%%%   which this gateway retries as a failed send, and keeps `false' for a
%%%   definitive refusal of a session that is not placed. The answer carries no
%%%   reason, so every `false' is handled the same way: not delivered.
%%%   - The attempt settles as not delivered and the notice is kept, under its
%%%     key, in a retry set beside the pending store, to be sent again after a
%%%     backoff: decorrelated jitter, delay = min(Max, uniform(Base, 3 x the
%%%     previous delay)), Base notify_unacked_retry_base_ms (1000), Max
%%%     notify_unacked_retry_max_ms (60000). The first resend comes 1 to 3 s
%%%     after the refusal; the delay averages about 34 s at steady state
%%%     (simulated), so 5,000 refused keys cost about 150 resends a second.
%%%   - Neither a failure nor a success for the breaker (record_result/2): the
%%%     server answered, so it is not failing, and it recorded nothing, so this
%%%     is no proof of recovery. A refused half_open probe leaves the breaker
%%%     half_open and the next entry is probed. The generation fence on a
%%%     worker's result (Gate 8 #4) is unchanged.
%%%   - Latest wins: a newer event for the key cancels the resend (a
%%%     DISCONNECTED after a refused CONNECTED is sent, the CONNECTED never
%%%     again). A resend in flight is waited for (per-key order), and its
%%%     result is dropped.
%%%   - A restarted agent owner's notify_settled/4 waits for a resend of its key
%%%     in flight and cancels one still waiting (superseded) before it answers:
%%%     the owner presents the session to the server again next, and a resend
%%%     of the predecessor's refused DISCONNECTED must not follow that.
%%%   - A CONNECTED is resent only while this node still holds its session
%%%     (yuzu_gw_registry:lookup_local_session/1, read when the backoff ends;
%%%     a registry that is not running does not stop it). It has no time limit:
%%%     a live session the server does not record is the failure this exists
%%%     for, and the alert names it.
%%%   - Slow phase (a stopgap until the answer carries a refusal reason, #6059):
%%%     a refusal the server will repeat for as long as the session lives
%%%     (stale_connected_session, cluster_affinity_violation,
%%%     session_held_by_other_agent) looks the same as
%%%     a transient one. So once notify_unacked_slow_after_ms (900000, 15 min)
%%%     has passed since a CONNECTED's first refusal without an
%%%     acknowledgement (time it spends held during an upstream outage counts
%%%     too), each next resend comes 0.8 to 1 x notify_unacked_slow_max_ms
%%%     (600000) later: a fixed interval jittered down by up to 20%, not
%%%     decorrelated jitter: its floor stays the base (1 s), so even with a
%%%     600 s cap a third of its draws fall below the cap, anywhere down to
%%%     1 s, and it needs several more refusals to climb from the ~34 s it was
%%%     at. At the defaults 5,000 slowed keys cost about 9 resends a second
%%%     instead of 150. The threshold is time, not a refusal count (#6077): a
%%%     key refused quickly many times (a degraded route store refusing for a
%%%     minute) is not slowed, so it is recorded within the normal backoff
%%%     (at most 60 s) once the server reads again. Whether an entry is slow is
%%%     decided once, when the refusal is settled (settle_unacked1/5), and
%%%     stored in the entry (`slow'), so the count of slowed entries leaves
%%%     with exactly the entries it entered with. An acknowledgement, a newer
%%%     event for the key or the end of the session removes the entry, and with
%%%     it its first-refusal time: a later refusal starts again from zero. A
%%%     DISCONNECTED is never slowed: its window bounds it already, and a slow
%%%     delay would push its last resend past the window. Counted in
%%%     yuzu_gw_upstream_notify_unacked_slow_keys (entries in the slow phase).
%%%   - A DISCONNECTED is resent for at most notify_unacked_disconnected_window_ms
%%%     (120000) after its first refusal, then counted lost (unacknowledged).
%%%     The only `false' a DISCONNECTED gets is unknown_session: harmless when
%%%     the server never knew the session or already removed it; otherwise (a
%%%     replica that could not read the directory) the route row it would have
%%%     removed stops being routable when its 90 s lease runs out, so a resend
%%%     after that changes nothing.
%%%   - Bounded: resends take at most ?MAX_UNACKED_INFLIGHT (5) of the ten
%%%     notify slots, and the pending store is drained first on every pass, so
%%%     a fresh CONNECTED or DISCONNECTED always has at least five slots and
%%%     the first one free. One entry per key; at most notify_pending_max
%%%     entries (a refusal past that is lost, unacknowledged). When nothing is
%%%     held, a due resend is the half_open probe. A resend that fails (a
%%%     transport error) is given back to the pending store like any failed send.
%%%   - Planned stop: when the last gasp begins, a refused CONNECTED still
%%%     waiting is dropped (lost, shutdown: the session ends with the stop) and
%%%     a refused DISCONNECTED still waiting goes to the head of the pending
%%%     store and is sent; a refusal during the last gasp is not resent (lost,
%%%     unacknowledged).
%%%   - Counted in yuzu_gw_upstream_notify_unacknowledged_total{event} (every
%%%     `false'), yuzu_gw_upstream_notify_unacked_keys (entries waiting) and
%%%     yuzu_gw_upstream_notify_unacked_ended_total{outcome}; a WARN (at most one
%%%     a second, warn_limited notify_unacknowledged) names the agent. The retry
%%%     set is volatile, like the pending store.
%%%
%%% Includes a circuit breaker to prevent cascading failures when the
%%% upstream server is unreachable. States:
%%%   closed    — RPCs pass through; consecutive failures tracked
%%%   open      — RPCs fail immediately with {error, circuit_open}
%%%   half_open — one probe RPC allowed; success closes, failure reopens
%%%               (a call path RPC, or one held notification as the probe)
%%%
%%% One breaker per endpoint (#5648):
%%%   The channel to the server (`default_channel') can have several endpoints (the
%%%   "pair" shape: this gateway dials both server replicas). Each endpoint has
%%%   its OWN breaker (#ep{}: state, consecutive failures, generation, backoff,
%%%   timer), so one hung replica opens its own breaker and the healthy one keeps
%%%   serving. cb_state / cb_failures / cb_gen / cb_cur_timeout / cb_timer on the
%%%   state record are the AGGREGATE the rest of this module reads (the proxy gate,
%%%   drain/1, the replay pump): closed while any endpoint is closed, else
%%%   half_open while any is half_open, else open; the aggregate generation moves
%%%   whenever the aggregate ENTERS half_open (from any state, closed -> half_open
%%%   included), the only moment a stale result could otherwise be taken for a
%%%   fresh one. With one endpoint the aggregate is that endpoint's breaker
%%%   field for field, which is the breaker this module always had.
%%%   - A call reports which endpoint answered (yuzu_grpc_client option
%%%     report_endpoint; a result with no endpoint, such as an old-shape mock,
%%%     is endpoint 1) and is charged to THAT endpoint only. A call that never
%%%     reached a connection (no endpoint to blame: every endpoint it may use is
%%%     down) is charged to the endpoints it was allowed to use, so a dead
%%%     endpoint beside a hung one still trips.
%%%   - FENCES. The generation of every endpoint is snapshotted before a call
%%%     (the lock-free endpoint cell, or the record for a worker this process
%%%     starts); the result counts against endpoint E only if E is not open and
%%%     E's generation still equals its snapshot, so a late timeout of a call
%%%     made before E last moved cannot reopen it, and a flood of timeouts after
%%%     E opened is ignored (never a crash of this process).
%%%   - AVOIDANCE. A call asks the client to avoid every endpoint whose breaker is
%%%     not closed (option avoid). There is no fallback to an avoided endpoint.
%%%   - PROBES. A half_open endpoint is probed by ONE call at a time: a token per
%%%     endpoint in the endpoint cell, taken by compare-and-swap only by callers
%%%     that report results and released when the probe is decided or after its
%%%     deadline. With one endpoint there is no token (as ever, every call passes
%%%     while half_open and the first result decides).
%%%   - FAILOVER. A re-presented ProxyRegister (reregister_session/3), a replayed
%%%     ProxyRegister and ProxyInventory are idempotent: when such a call fails in
%%%     a way that counts against the breaker, it is tried ONCE more on another
%%%     endpoint whose breaker is closed, inside the caller's deadline. A live
%%%     ProxyRegister (it mints a session and can spend an enrollment token),
%%%     NotifyStreamStatus (ordered pairs) and ForwardGuardianMessage are never
%%%     retried ON ANOTHER ENDPOINT within one call; they still avoid endpoints that
%%%     are not closed. A Guardian forward that fails is HELD and sent again by the
%%%     hold (see "Guardian forwards: the hold" below), a later call of its own.
%%%   - /readyz and the metrics read the endpoint cell (endpoint_states/0), never
%%%     this process: ready while at least one endpoint is usable (its breaker not
%%%     open and, with several endpoints, a connection up).
%%%
%%% A lost connection is one failure (#5695):
%%%   The proxied calls, notification sends and replays run with the client's
%%%   `report_conn' option, so a call that ended because its CONNECTION closed or
%%%   went away comes back as {error, {connection_lost, Conn}} (see
%%%   yuzu_grpc_client). The breaker counts the first such result for a
%%%   connection as one failure and ignores the rest (cb_lost_conns): one dropped
%%%   connection with 50 calls on it used to be 50 failures, which opened the
%%%   breaker against a server that was up and answering on the next connection.
%%%   A server that keeps dropping connections still opens it: every connection
%%%   it drops is a failure, and while the channel backs off between redials the
%%%   calls that find no connection fail one by one.
%%%
%%% Registration replay: what the server says it does not know (#5695):
%%%   A breaker recovery replays nothing by itself. It used to: on the
%%%   half_open -> closed transition, and on any success after a failure while
%%%   closed, every agent the registry held was re-proxied, in case the server
%%%   was a fresh instance with an empty registry. That replayed the whole fleet
%%%   to a server that had lost nothing whenever one connection dropped (5,000
%%%   agents and 5,000 repeated CONNECTED notices for one reset connection), and
%%%   a failure during that replay opened the breaker again and started over.
%%%   The server tells the gateway what it does not know: every BatchHeartbeat
%%%   answer lists the sessions of the batch it does not hold
%%%   (unknown_session_ids, typically right after a server restart), and those
%%%   are replayed (the targeted replay below). A full replay of every agent this
%%%   node holds runs only on evidence that the server lost its state:
%%%     - a heartbeat verdict whose directory_unknown_session_count (the listed
%%%       sessions the server's route directory does not know) is at least half
%%%       of its batch and at least the evidence floor (verdict_floor/1: one
%%%       session per 64 this node holds, at least 1, at most 16), or that the
%%%       server marked truncated while naming at least one such session. A
%%%       listed session the directory DOES know (the answering replica lacks a
%%%       local entry or delivery path for it, routine with several upstream
%%%       servers, #9214) is replayed on its own and is no evidence;
%%%     - and no full replay ended in the last ?FULL_REPLAY_COOLDOWN_MS (60 s),
%%%       so a server that keeps answering "unknown" costs at most one full
%%%       replay a minute on top of the targeted replays;
%%%   counted as registration_replay_triggered{trigger="server_lost_state"}. A
%%%   lost CONNECTED notification also starts one (notify_loss, below), and so
%%%   does the replay_registrations cast (trigger="manual"; nothing in the
%%%   gateway sends it). The full replay:
%%%     - after a start jitter (registration_replay_start_jitter_ms), the
%%%       registry's agents table is walked in chunks of ?REPLAY_CHUNK
%%%       {AgentId, SessionId} pairs (ets:select/3, the table safe_fixtable'd
%%%       while walking): no copy of the fleet's requests in this process;
%%%     - each entry is replayed by its own monitored worker, which waits for
%%%       a `replay' permit (at most upstream_replay_concurrency of the register
%%%       pool, so live registrations keep the rest and are served first),
%%%       re-verifies the agent and reads its stored request when it runs;
%%%     - at most replay_limit workers at once (one while half_open: the
%%%       probe), and only while the held notifications plus the replays in
%%%       flight stay under half of notify_pending_max (every adopted replay
%%%       makes the agent re-send its CONNECTED);
%%%     - the breaker opening aborts the rest; the next verdict that shows
%%%       the server still does not know the sessions starts again.
%%%   Rate = replay_limit / server latency: 5,000 agents at 24 in flight and
%%%   50 ms per call take about 10 s.
%%%
%%% Targeted replay on a heartbeat verdict (#1197):
%%%   The server answers every BatchHeartbeat with the sessions it does not
%%%   know. yuzu_gw_heartbeat_buffer casts those ids to replay_sessions/1,
%%%   which queues exactly the ones this node still holds onto the same replay
%%%   (ahead of a full walk's remaining chunks).
%%%   One pending entry per agent, a guard window against replaying a session
%%%   again right after it was replayed, and a queue cap bound the work a
%%%   verdict can create. A verdict that arrives while the breaker is open is
%%%   dropped and counted (a later heartbeat lists the sessions again); one
%%%   that arrives half_open is queued, and its first replay RPC is the probe.
%%%   After a server restart every agent is listed within one heartbeat
%%%   interval (each agent's next heartbeat). A full replay starts only when
%%%   the server's route directory has lost the sessions (the verdict's
%%%   directory-unknown count); with the directory intact the listed sessions
%%%   are replayed one by one, up to 4096 per verdict.
%%%
%%% Configuration (sys.config / application env):
%%%   circuit_breaker_failure_threshold   - consecutive failures to trip
%%%                                          (default 5, valid 1..1000)
%%%   circuit_breaker_reset_timeout_ms    - initial open duration
%%%                                          (default 10000, valid 100..3600000)
%%%   circuit_breaker_max_reset_timeout_ms - max backoff cap
%%%                                          (default 30000, valid 100..3600000;
%%%                                          raised to the initial duration when
%%%                                          it is below it, with a warning)
%%%   registration_replay_start_jitter_ms - most random delay before a full
%%%                                          replay starts (default 1000, valid
%%%                                          0..60000). registration_replay_spacing_ms
%%%                                          is no longer read (the drip it paced
%%%                                          is gone)
%%%   upstream_call_timeout_ms            - a proxied call's budget when its
%%%                                          caller gives no deadline (default
%%%                                          30000, valid 100..300000)
%%%   upstream_rpc_timeout_ms             - longest one proxied call or replay
%%%                                          may take (default 5000, valid
%%%                                          100..60000)
%%%   upstream_idle_probe                 - with several endpoints, probe a half_open
%%%                                          endpoint with an empty BatchHeartbeat
%%%                                          whenever none is out (default true)
%%%   upstream_{register,replay,inventory}_concurrency,
%%%   upstream_{register,inventory}_queue_max - permits and wait queues, see
%%%                                          yuzu_gw_upstream_regulator
%%%   registration_replay_session_guard_ms - how long a replayed session is not
%%%                                          queued again by a verdict
%%%                                          (default 10000, valid 0..3600000)
%%%   registration_replay_queue_max       - most agents the replay queue holds
%%%                                          (default 10000, valid 1..1000000)
%%%   notify_pending_max                  - most stream-status notification keys
%%%                                          held while they cannot be sent
%%%                                          (default 10000, valid 1..1000000)
%%%   notify_unacked_retry_base_ms        - first backoff of a notice the server
%%%                                          refused (default 1000, valid 10..60000)
%%%   notify_unacked_retry_max_ms         - longest backoff (default 60000, valid
%%%                                          100..3600000, raised to the base)
%%%   notify_unacked_disconnected_window_ms - how long a refused DISCONNECTED is
%%%                                          resent (default 120000, valid 0..3600000)
%%%   notify_unacked_slow_after_ms        - how long after its first refusal,
%%%                                          without an acknowledgement, a
%%%                                          CONNECTED starts being resent at the
%%%                                          slow interval (default 900000, valid
%%%                                          0..86400000; 0 slows it from its
%%%                                          first refusal). notify_unacked_slow_after
%%%                                          (a refusal count) is no longer read: a
%%%                                          warning names it when it is set
%%%   notify_unacked_slow_max_ms          - the slow interval: each slowed resend
%%%                                          comes 0.8 to 1 x this later (default
%%%                                          600000, valid 100..3600000, raised to
%%%                                          notify_unacked_retry_max_ms)
%%   cluster_id                         — this gateway's trust-zone/region id,
%%                                          stamped on every StreamStatusNotification
%%                                          (default <<"default">>; ADR-2002 §7)
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_upstream).
-behaviour(gen_server).

-include("yuzu_grpc_client.hrl").

%% API
-export([start_link/0,
         proxy_register/1,
         proxy_register/2,
         proxy_inventory/1,
         proxy_inventory/2,
         notify_stream_status/5,
         notify_settled/4,
         reregister_session/3,
         forward_guardian_message/2, forward_guardian_message/3,
         replay_sessions/1,
         replay_sessions/2,
         circuit_state/0]).
%% Planned stop (yuzu_gw_app:prep_stop/1, #5695).
-export([begin_stop/0, last_gasp/1]).
%% Read without a call into this process, so they answer while it is inside a
%% slow RPC: the breaker state for /readyz (yuzu_gw_health), the lane counts for
%% the pressure sampler (yuzu_gw_upstream_pressure).
-export([circuit_state_now/0, lane_snapshot/0]).
%% The per-endpoint breakers (#5648), read without a call into this process too:
%% their states for /readyz and the gauges, the endpoints a caller that sends no
%% breaker result (the heartbeat flush) should avoid, and the endpoint labels.
-export([endpoint_states/0, avoid_set/0, endpoint_labels/0]).
-export([do_rpc/6, take_probe_token/2, last_gasp_plan/1, notify_call_mode/2]).  %% for testing (the failover and avoid rules of one call; the probe token)
-export([classify_guardian_result/1, guardian_limit/0]).  %% for testing (how a Guardian forward's result decides its entry)
-export([encode_request/2]).  %% for testing (the request size bound, on the real encoder)
-export([classify_tls_error/1]).  %% for testing (R-3 TLS-error classifier)
-export([call_timeout/0]).        %% for testing (upstream_call_timeout_ms validation)
%% The streams the lanes other than the permit pools can hold open on the
%% upstream connections (read by yuzu_gw_upstream_regulator).
-export([reserved_streams/0]).
%% The reason/stacktrace redaction format_status/1 applies, shared with the
%% crash-report filter (yuzu_gw_crash_redact), which applies it to the parts of
%% a report OTP prints outside format_status.
-export([redact_reason/1, redact_why/1, redact_stack/1]).

%% gen_server callbacks
-export([init/1, handle_call/3, handle_cast/2, handle_info/2, terminate/2, code_change/3,
         format_status/1]).

-define(SERVER, ?MODULE).
-define(MAX_NOTIFY_INFLIGHT, 10).
%% Dedicated in-flight cap for Guardian drift-event forwards, separate from
%% MAX_NOTIFY_INFLIGHT so a drift storm can't starve stream-status notifies
%% and vice-versa. Larger than notify because drift events carry enforcement
%% evidence; still bounded (NFR — no unbounded process spawn under a slow
%% upstream). It is a compile-time ceiling: reserved_streams/0 is derived from it, so
%% the optional guardian_forward_max_inflight key can only LOWER the live limit (the
%% drain window starts there). Forwards over the limit are held, not dropped.
-define(MAX_GUARDIAN_INFLIGHT, 50).
%% The hold's timing (see "Guardian forwards: the hold"): the sweep, gauge and
%% safety-net tick; the attempt limit for answered errors and the window in which
%% an upstream success makes it count (guardian_retry/8 adds the second condition); how many times an entry may be in flight when
%% its sender dies before it is given up; and the bounds of one slice of expiry work
%% (the sweep, and the dequeue-side expiry of the drain): at most GUARDIAN_SLICE_US
%% microseconds of work, and at most GUARDIAN_SLICE_MAX entries as a safety bound.
-define(GUARDIAN_TICK_MS, 1000).
%% How often the tick sweeps the owed rows (yuzu_gw_guardian_store:sweep_owed/1).
-define(OWED_SWEEP_MS, 30000).
-define(GUARDIAN_ANSWERED_LIMIT, 8).
-define(GUARDIAN_HEALTHY_WINDOW_MS, 30000).
-define(GUARDIAN_CRASH_LIMIT, 2).
-define(GUARDIAN_SLICE_US, 5000).
-define(GUARDIAN_SLICE_MAX, 1000).
%% The gateway's own deadline on a Guardian worker: the RPC timeout plus this margin.
%% The client is trusted to answer within the timeout, but a worker that does not
%% would hold a drain slot and its agent's FIFO for ever, so this process kills it.
-define(GUARDIAN_DEADLINE_MARGIN_MS, 2000).
%% yuzu_gw_heartbeat_buffer sends its BatchHeartbeat chunks one after another.
-define(HEARTBEAT_FLUSH_STREAMS, 1).
%% A proxied call gun refused locally (too_many_streams: the connection is at
%% the server's concurrent-stream limit) waits this long before it asks for a
%% permit again, doubling to the maximum: long enough for the channel to tell
%% the regulator of a lowered limit, short against a call's deadline.
-define(STREAM_LIMIT_PAUSE_MS, 10).
-define(STREAM_LIMIT_PAUSE_MAX_MS, 100).
-define(DEFAULT_CALL_TIMEOUT_MS, 30000).
-define(MIN_CALL_TIMEOUT_MS, 100).
-define(MAX_CALL_TIMEOUT_MS, 300000).
-define(DEFAULT_RPC_TIMEOUT_MS, 5000).
%% The margin after a probe token's hold before the idle-probe tick looks again.
-define(IDLE_PROBE_PAUSE_MS, 1000).
-define(MAX_RPC_TIMEOUT_MS, 60000).
%% Kept back from a caller's deadline for its answer to travel back to the agent,
%% so the upstream RPC always ends before the agent stops waiting.
-define(DEADLINE_MARGIN_MS, 200).
%% A proxied call with less than this left is not started (the server would
%% hardly answer in time, and the caller is about to give up).
-define(MIN_USEFUL_MS, 250).
-define(DEFAULT_CB_THRESHOLD, 5).
%% The valid range of circuit_breaker_failure_threshold: 0 would trip the breaker
%% on the first failure, and a value past 1000 is not a threshold.
-define(MIN_CB_THRESHOLD, 1).
-define(MAX_CB_THRESHOLD, 1000).
-define(DEFAULT_CB_RESET_MS, 10000).
%% The longest the breaker stays open before it probes again (#5695: was
%% 300000). The backoff doubles 10 s, 20 s, then stays at 30 s, so a server that
%% returns is used again within about 30 s, and a down server is probed twice a
%% minute: one held notification or proxied call each time, nothing a server
%% cannot absorb. YuzuGatewayUpstreamCircuitOpened relies on reopens at least
%% this often (its 5-minute window).
-define(DEFAULT_CB_MAX_RESET_MS, 30000).
%% The valid range of both circuit_breaker_*reset_timeout_ms keys (100 ms to 1 h).
%% The floor keeps the half_open probe from becoming a ~1 kHz loop (a 1 ms base
%% or cap reopens and re-probes every millisecond).
-define(MIN_CB_TIMEOUT_MS, 100).
-define(MAX_CB_TIMEOUT_MS, 3600000).
%% A full replay (after the upstream recovered) starts after a uniform random
%% delay of 0 to registration_replay_start_jitter_ms, so the gateways that saw
%% the same server come back do not all start their replays in the same
%% instant. 1 s spreads ten gateways' first permits (10 x 24 ProxyRegister) over
%% a second; it is small next to the replay itself (5,000 agents at 24 in
%% flight and 50 ms per call is about 10 s). Valid 0 to 60000.
-define(DEFAULT_REPLAY_JITTER_MS, 1000).
-define(MAX_REPLAY_JITTER_MS, 60000).
%% Rows read from the registry's agents table per step of a full walk: the
%% upstream's heap holds at most this many {AgentId, SessionId} pairs at once.
-define(REPLAY_CHUNK, 500).
%% The registry's agents table (yuzu_gw_registry ?TABLE, named, public). A full
%% replay walks it in chunks with ets:select/3; see walk_chunk/1 for the two
%% columns it reads.
-define(AGENTS_TABLE, yuzu_gw_agents).
%% The longest a replay worker waits for a permit. Live registrations are
%% served first, so a replay can wait while a storm of them holds the pool.
-define(REPLAY_PERMIT_WAIT_MS, 60000).
-define(DEFAULT_REPLAY_SESSION_GUARD_MS, 10000).
-define(MAX_REPLAY_SESSION_GUARD_MS, 3600000).
-define(DEFAULT_REPLAY_QUEUE_MAX, 10000).
-define(MAX_REPLAY_QUEUE_MAX, 1000000).
%% The floor of the derived default (default_notify_pending_max/0).
-define(MIN_DEFAULT_NOTIFY_PENDING_MAX, 15000).
%% How often the held-notification high-water mark is rotated.
-define(NOTIFY_HWM_TICK_MS, 60000).
%% Notify sends in flight during a planned stop's last gasp. Proxied calls are
%% refused by then, so the 56 permit streams are free: 64 notify + 50 Guardian
%% + 1 heartbeat flush = 115 stay under 128 streams per connection, the C++
%% server's DEFAULT (its --grpc-max-concurrent-streams; see
%% yuzu_gw_upstream_regulator). A server run with a lower limit declares it in
%% its HTTP/2 SETTINGS, and gun then refuses the last-gasp sends past it
%% locally (too_many_streams): the last gasp does not retry, so each such
%% notification is counted lost (notify_lost{reason="shutdown"}), like any
%% other failed last-gasp send.
-define(STOP_NOTIFY_INFLIGHT, 64).
-define(MAX_NOTIFY_PENDING_MAX, 1000000).
%% The deadline the gateway itself puts on a half_open notify probe (#4632): after
%% this long without a result the probe worker is killed and the probe fails like
%% any other failed probe. The default is of the order of the vendored client's own
%% bounds for one call (connect 5 s, handshake 4.5 s, response 5 s, which the
%% gateway does not control); 100 ms to 5 min is the range of the sibling
%% upstream_call_timeout_ms.
-define(DEFAULT_NOTIFY_PROBE_TIMEOUT_MS, 15000).
-define(MIN_NOTIFY_PROBE_TIMEOUT_MS, 100).
-define(MAX_NOTIFY_PROBE_TIMEOUT_MS, 300000).
%% Most session ids one replay_sessions cast may name. The same bound as
%% ?MAX_VERDICT_IDS in yuzu_gw_heartbeat_buffer, which applies it before the
%% cast; keep the two equal.
-define(MAX_REPLAY_SESSION_IDS, 4096).
%% After a full replay ends, a verdict does not start another one for this long
%% (the targeted replay still runs): a server that keeps listing sessions as
%% unknown after they were replayed costs at most one full replay a minute.
-define(FULL_REPLAY_COOLDOWN_MS, 60000).
%% The connections the breaker has counted as lost (one failure each), newest
%% first. A lost connection's calls all end within one RPC timeout of the loss,
%% and the channel has a handful of connections, so a short list is enough.
-define(MAX_LOST_CONNS, 16).
%% NOTIFY-ACK (#5695): notices the server answered acknowledged=false (see
%% "Notices the server did not acknowledge" in the module doc). The backoff is
%% decorrelated jitter, delay = min(Max, uniform(Base, 3 x the previous delay)):
%% Base 1 s, so the first resend comes 1 to 3 s after the refusal (a degraded
%% route store usually recovers within seconds); Max 60 s, so a server that
%% starts accepting again has every refused notice within about a minute, and
%% 5,000 refused keys cost about 150 resends a second at steady state (the mean
%% delay is about 34 s, simulated). Base 10 ms to 60 s, Max 100 ms to 1 h
%% (raised to Base when below it).
-define(DEFAULT_UNACKED_BASE_MS, 1000).
-define(MIN_UNACKED_BASE_MS, 10).
-define(MAX_UNACKED_BASE_MS, 60000).
-define(DEFAULT_UNACKED_MAX_MS, 60000).
-define(MIN_UNACKED_MAX_MS, 100).
-define(MAX_UNACKED_MAX_MS, 3600000).
%% How long a refused DISCONNECTED is resent after its first refusal: past the
%% server's 90 s route lease (kGatewayRouteLeaseTtlSecs) the row a missed
%% DISCONNECTED would have removed is no longer routable anyway, so a resend
%% changes nothing. 0 (never resent) to 1 h.
-define(DEFAULT_UNACKED_DISC_WINDOW_MS, 120000).
-define(MAX_UNACKED_DISC_WINDOW_MS, 3600000).
%% The slow phase (stopgap until the refusal carries a reason, #6059): once
%% this long has passed since a CONNECTED's first refusal without an
%% acknowledgement (held time during an upstream outage included), it is resent every 0.8 to 1 x the slow max. Time, not a refusal
%% count (#6077): 10 refusals came in as little as 33 s at the default backoff,
%% so a server refusing CONNECTED for 60 s (a degraded route store, measured at
%% 5,000 agents) slowed 1,512 of 5,000 sessions, which then sat unrecorded for
%% up to 10 minutes after it recovered. 15 minutes is well past a typical
%% degraded-route-store outage, so a refusal of a minute (or ten) slows no one
%% and every session is recorded within the normal backoff (at most the max,
%% 60 s) of the recovery. The cost: a CONNECTED the server will never accept
%% is resent at the normal backoff for up to 15 minutes before it is slowed,
%% about 150 resends a second for 5,000 such keys. 0 (slowed from the first
%% refusal) to 24 h. The slow max is 100 ms to 1 h like the max, and raised to
%% the max when below it.
-define(DEFAULT_UNACKED_SLOW_AFTER_MS, 900000).
-define(MAX_UNACKED_SLOW_AFTER_MS, 86400000).
-define(DEFAULT_UNACKED_SLOW_MAX_MS, 600000).
-define(MIN_UNACKED_SLOW_MAX_MS, 100).
-define(MAX_UNACKED_SLOW_MAX_MS, 3600000).
%% The most resends in flight at once: half the notify lane, so fresh notices
%% always have the other half (and are drained first on every pass).
-define(MAX_UNACKED_INFLIGHT, (?MAX_NOTIFY_INFLIGHT div 2)).

%% The lock-free cell: an `atomics' array behind a persistent_term, written only
%% by this process and read by anyone. It exists because everything else this
%% process knows is behind its mailbox, and a mailbox read waits for the RPC in
%% progress; the two readers (the readiness probe and the pressure sampler) must
%% answer exactly when that RPC is slow.
%%   (slot 1) unused: it was IN_RPC, when this process made RPCs itself. It
%%             makes none now (proxied calls run in the caller, replays and
%%             notifications in workers); kept so the slot numbers stay.
%%   NOTIFY    stream-status notifications in flight (of MAX_NOTIFY_INFLIGHT)
%%   GUARDIAN  Guardian forwards in flight (of MAX_GUARDIAN_INFLIGHT)
%%   CB        the breaker state (CB_CLOSED, CB_OPEN, CB_HALF_OPEN), published by
%%             publish_breaker/1 wherever cb_state is assigned: init/1, the
%%             circuit_half_open timer, on_success/1 from half_open and
%%             trip_circuit/1. A new assignment of cb_state must publish too.
%%   NOTIFY_LIMIT  the notify slots drain/1 may fill now: MAX_NOTIFY_INFLIGHT
%%             (a replay no longer holds one back: it does not wait on notify
%%             slots).
%%   CB_GEN    cb_gen, the breaker generation (bumped on every entry into
%%             half_open), published with it by publish_breaker/2. A proxied
%%             call reads it before its RPC and hands it back with the result,
%%             so a result from before the breaker last moved is ignored.
%%   STOPPING  1 from begin_stop/0 on (a planned stop): proxied calls are
%%             refused with `stopping' instead of asking for a permit.
-define(CELL, {?MODULE, cell}).
-define(CELL_SLOTS, 7).
-define(CELL_IN_RPC, 1).
-define(CELL_NOTIFY, 2).
-define(CELL_GUARDIAN, 3).
-define(CELL_CB, 4).
-define(CELL_NOTIFY_LIMIT, 5).
-define(CELL_CB_GEN, 6).
-define(CELL_STOPPING, 7).
-define(CB_CLOSED, 0).
-define(CB_OPEN, 1).
-define(CB_HALF_OPEN, 2).

%% The per-endpoint cell (#5648): a separate `atomics' array behind its own
%% persistent_term, of a FIXED size so it is never replaced. The 7-slot cell above
%% is left alone (init_cell/0 and grow_cell/0 test its size against ?CELL_SLOTS).
%% Slot 1 is the endpoint count; endpoint E (1..?MAX_ENDPOINTS) has three slots
%% from 1 + (E - 1) * 3: its breaker state (?CB_*), its generation (bumped on every
%% entry into half_open, like cb_gen) and its probe token (the monotonic ms until
%% which a probe call holds it; 0 or a time in the past is free). Written by this
%% process, except the token, which callers take by compare_exchange. Signed, as
%% monotonic time can be negative.
-define(EP_CELL, {?MODULE, ep_cell}).
-define(EP_LABELS, {?MODULE, ep_labels}).
-define(MAX_ENDPOINTS, 16).
-define(EP_CELL_SLOTS, (1 + ?MAX_ENDPOINTS * 3)).
-define(EP_STATE(E), (2 + (E - 1) * 3)).
-define(EP_GEN(E), (3 + (E - 1) * 3)).
-define(EP_TOKEN(E), (4 + (E - 1) * 3)).
%% Time added to an RPC's timeout for the probe token's hold.
-define(PROBE_TOKEN_SLACK_MS, 1000).
%% The channel every upstream call is made on.
-define(UPSTREAM_CHANNEL, default_channel).

%% CC-03 wire-capability handshake (proto/yuzu/gateway/v1/gateway.proto,
%% StreamStatusNotification.wire_capabilities): the literal this gateway
%% build advertises to prove its vendored agent.proto carries
%% CommandRequest.dispatch_tag = 9 and forwards it untouched. See
%% encode_command_request/1 in yuzu_gw_proto.erl for the forwarding half.
-define(WIRE_CAP_DISPATCH_TAG_V1, <<"command_dispatch_tag_v1">>).

%% The tag of the exception encode_request/2 raises: the request could not be
%% encoded in this process (see do_rpc/4).
-define(LOCAL_ENCODE_FAILED, yuzu_gw_local_encode_failed).

%% The largest request the server accepts: the receive limit of a stock gRPC
%% server (4 MiB; no SetMaxReceiveMessageSize override exists on the server). A
%% request over that bound can still arrive at this module, and the server would
%% answer RESOURCE_EXHAUSTED before its handler runs. That is a fact about the
%% request, so encode_request/2 refuses it here as a local encode failure, and
%% RESOURCE_EXHAUSTED stays a status that counts against the upstream (a server
%% out of memory or threads answers it too).
-define(MAX_REQUEST_BYTES, 4194304).

%% The statuses that say the request was wrong, not that the upstream is
%% unhealthy: INVALID_ARGUMENT (the server's agent id and enrollment field
%% checks) and FAILED_PRECONDITION (a superseded replay) are the two the server
%% returns on these RPCs today; NOT_FOUND, ALREADY_EXISTS and OUT_OF_RANGE are
%% the same class by the gRPC definition (the server never returns them here).
%% Such an answer proves nothing about the upstream, so on a live call it neither
%% fails nor recovers the breaker (see record_result/2); the one exception, a
%% replay answered FAILED_PRECONDITION, is a breaker success (do_replay_one).
%% Every other status counts.
%% The message the server answers a refused re-registration with (the C++ constant
%% kReregistrationRefusalPublicMessage in agent_reregistration_gate.hpp: keep the two in step).
-define(REREGISTRATION_REFUSAL_MESSAGE, <<"re-registration requires proof of the agent identity">>).
-define(IS_REQUEST_FAULT(Status), (Status =:= ?GRPC_STATUS_BIN_INVALID_ARGUMENT orelse
                                   Status =:= ?GRPC_STATUS_BIN_NOT_FOUND orelse
                                   Status =:= ?GRPC_STATUS_BIN_ALREADY_EXISTS orelse
                                   Status =:= ?GRPC_STATUS_BIN_FAILED_PRECONDITION orelse
                                   Status =:= ?GRPC_STATUS_BIN_OUT_OF_RANGE)).

%% What do_rpc returns. A local_error is an exception raised by the request
%% encoder in this process: the request never left the gateway.
-type rpc_result() :: {ok, term()} | {error, term()} | {local_error, {atom(), term()}}.
%% What the breaker is told of a call: its result, or `caller_deadline' for one
%% that its caller's deadline cut short (breaker_result/2).
-type breaker_result() :: rpc_result() | caller_deadline.
%% What a call knows about the endpoints it was made against (#5648), sent with
%% its result so the right breakers are charged:
%%   ep       the endpoint whose connection answered; `none' when the call never
%%            reached a connection (charged to `targets'); `skip' when it was not
%%            made at all (nothing to charge)
%%   targets  the endpoints the call was allowed to use
%%   snap     each endpoint's generation before the call (the fence)
%%   probe    the endpoint whose probe token the call holds, or `undefined'
%%   timeout  the ms the call was given, with timed_out: whether it ran out of them
%%   token    the value the call stored in that token (release is a compare-and-swap
%%            on it, so a call never frees a newer holder's token)
%% (A failed first attempt of a failover is charged at once, before the retry is
%% made: failover/7.)
-type rpc_info() :: #{ep := none | skip | pos_integer(),
                      targets := [pos_integer()],
                      snap := #{pos_integer() => integer()},
                      probe := undefined | pos_integer(),
                      avoid => [pos_integer()],
                      timeout => pos_integer(),
                      timed_out => boolean(),
                      token => integer()}.
%% What a notification worker reports: an rpc_result, with an OK answer of
%% acknowledged=false told apart as `unacknowledged' (ack_result/1): the
%% server answered but did not record the notice.
-type notify_result() :: rpc_result() | unacknowledged.
%% The probe a Guardian send is: the half_open endpoint and the token it holds, or
%% `none' for a send that is not one.
-type guardian_ticket() :: none | {pos_integer(), integer()}.

%% A notice the server answered acknowledged=false, held for a resend (NOTIFY-ACK).
%%   status  {waiting, TimerRef}  the backoff runs ({timeout, TimerRef,
%%                                {notify_unacked_due, Key}} ends it);
%%           ready                due, queued in notify_unacked_ready;
%%           inflight             a resend (or a send from the pending store) is
%%                                out, and its result decides;
%%           held                 a resend failed (a transport error) and was
%%                                given back to the pending store, which sends it.
%%   delay   the last backoff delay (ms), the next one is derived from it.
%%   first   when the server first refused this event (monotonic ms).
%%   refusals how many times in a row the server refused this event (logs).
%%   slow    whether the entry is in the slow phase: a CONNECTED refused for
%%           notify_unacked_slow_after_ms or more since `first', decided once
%%           when the refusal was settled (never a DISCONNECTED). The slow
%%           count (notify_unacked_slow) reads this flag on the way in and out,
%%           so it cannot drift as the clock moves on.
-type unacked() :: #{event  := yuzu_gw_notify_queue:event(),
                     class  := connected | disconnected,
                     delay  := pos_integer(),
                     first  := integer(),
                     refusals := pos_integer(),
                     slow   := boolean(),
                     status := {waiting, reference()} | ready | inflight | held}.

%% {AgentId, SessionId, stored RegisterRequest | walk}. A verdict entry carries
%% the request it was resolved with; a walk entry carries `walk' and its worker
%% reads the request from the registry when it runs.
-type replay_entry() :: {binary(), binary() | undefined, map() | walk}.

-type notify_probe() :: #{pid   := pid(),
                          mref  := reference(),
                          %% The deadline timer: a {notify_probe_timeout, Pid, Gen}
                          %% message to this process, cancelled when the probe resolves.
                          timer := reference(),
                          gen   := non_neg_integer(),
                          key   := yuzu_gw_notify_queue:key(),
                          event := yuzu_gw_notify_queue:event(),
                          %% The endpoint probed and the generations it was fenced with
                          %% (#5648), so a probe that ends with no result is still charged
                          %% to the right breaker.
                          ep    => pos_integer(),
                          snap  => #{pos_integer() => integer()},
                          token => integer()}.

%% One endpoint's breaker (#5648). The generation is bumped on every entry into
%% half_open, like the aggregate's.
-record(ep, {
    label           :: binary(),
    cb_state = closed :: closed | open | half_open,
    cb_failures = 0 :: non_neg_integer(),
    cb_gen = 0      :: non_neg_integer(),
    cb_cur_timeout  :: non_neg_integer(),
    cb_timer        :: reference() | undefined
}).

-record(state, {
    %% Notify workers in flight: pid => the key, class and event it is sending
    %% (so a failure can give the event back) and the breaker generation it was
    %% started under (so its result counts toward the breaker only if the
    %% breaker has not moved since, Gate 8 #4), or `resolved' once its result
    %% is in (its slot is freed by its 'DOWN').
    notify_pids     :: #{pid() => {yuzu_gw_notify_queue:key(), connected | disconnected,
                                   yuzu_gw_notify_queue:event(), non_neg_integer()}
                                  | resolved},
    %% Stream-status notifications held until a worker slot is free and the
    %% breaker is closed. Volatile: it does not outlive this process.
    notify_pending  :: yuzu_gw_notify_queue:t(),
    notify_pending_max :: pos_integer(),
    %% The most keys held at once in the current and the previous minute
    %% (rotated by notify_hwm_tick), so the reported high-water mark covers any
    %% scrape interval up to a minute.
    notify_hwm_cur  = 0 :: non_neg_integer(),
    notify_hwm_prev = 0 :: non_neg_integer(),
    %% A CONNECTED notification was lost (evicted or refused at a full store):
    %% run a full registration replay once the breaker is closed and the store
    %% has drained below half, so every agent re-sends its CONNECTED.
    heal_replay     = false :: boolean(),
    %% Planned stop (#5695): running; stopping (begin_stop/0: proxied calls
    %% refused, no replay, the cap raised); flushing (last_gasp/1: every held
    %% notification is sent whatever the breaker, up to STOP_NOTIFY_INFLIGHT at
    %% once, until flush_deadline); flushed (what was left is counted, later
    %% notifications are counted, not sent).
    mode            = running :: running | stopping | flushing | flushed,
    flush_from      = undefined :: undefined | gen_server:from(),
    flush_deadline  = undefined :: undefined | integer(),
    flush_timer     = undefined :: undefined | reference(),
    flush_sent      = 0 :: non_neg_integer(),
    %% How long a half_open notify probe may run before it is killed (ms).
    notify_probe_timeout_ms :: pos_integer(),
    %% Circuit breaker state
    cb_state        :: closed | open | half_open,
    cb_failures     :: non_neg_integer(),
    cb_threshold    :: non_neg_integer(),
    cb_base_timeout :: non_neg_integer(),
    cb_max_timeout  :: non_neg_integer(),
    cb_cur_timeout  :: non_neg_integer(),
    cb_timer        :: reference() | undefined,
    %% The connections whose loss the breaker has counted (one failure each,
    %% however many calls ended with them), newest first, at most ?MAX_LOST_CONNS.
    cb_lost_conns   = [] :: [pid()],
    %% The number of times the breaker entered half_open, and the held
    %% notification currently sent as the half_open probe (its worker, monitor,
    %% the generation it was started under, and the store key and event it
    %% took out of the store so a failure can give it back). The event stays
    %% out of format_status.
    cb_gen          = 0 :: non_neg_integer(),
    notify_probe    = undefined :: undefined | notify_probe(),
    %% Registration replay. replay_queue holds the entries still to re-proxy:
    %% the ones a heartbeat verdict named (with their stored request) and the
    %% current chunk of a full walk of the registry (request `walk', read by
    %% the worker). replay_len is its length, kept as a counter so nothing on
    %% the path is O(n) per step.
    replay_queue    :: [replay_entry()],
    replay_len = 0  :: non_neg_integer(),
    %% The full walk of the registry's agents table a recovery starts: idle,
    %% pending (the start jitter timer runs), or walking (an ets:select/3
    %% continuation, `start' before the first chunk, and the rows still to
    %% walk as an estimate for the depth gauge). The table is safe_fixtable'd
    %% by this process while walking.
    replay_walk = idle :: idle | {pending, reference(), server_lost_state | notify_loss | manual} |
                          {walking, start | '$end_of_table' | term(), non_neg_integer()},
    %% Replay workers in flight: pid => {AgentId, SessionId}. At most
    %% replay_limit (one while the breaker is half_open: the probe).
    replay_pids = #{} :: #{pid() => {binary(), binary() | undefined}},
    replay_limit    :: pos_integer(),
    replay_jitter_ms :: non_neg_integer(),
    %% When the replay now running started (monotonic ms), for its duration.
    replay_started = undefined :: undefined | integer(),
    %% When the last full walk ended (monotonic ms): a verdict starts no other
    %% one within ?FULL_REPLAY_COOLDOWN_MS of it.
    full_replay_ended = undefined :: undefined | integer(),
    %% Sessions replayed within the last session_guard_ms (monotonic ms of the
    %% pop that replayed them). Stamped when a replay worker is started for the
    %% session and removed again if that worker sent nothing (never stamped when
    %% an entry is queued or skipped here), and pruned on every verdict and when
    %% a replay ends, so it is bounded by the sessions replayed within one
    %% guard window.
    recent_replays   = #{} :: #{binary() => integer()},
    session_guard_ms :: non_neg_integer(),
    replay_queue_max :: pos_integer(),
    %% Guardian forward workers in flight (at most the drain window, itself at most
    %% MAX_GUARDIAN_INFLIGHT): pid => {AgentId, Seq, StoredAttempts, Reported,
    %% DeadlineTimer, Ticket, Tried}. Reported is true once the worker's result was handled;
    %% a DOWN of a worker that never reported is a crash. Ticket is {Endpoint, Token}
    %% when the send is the probe of a half_open endpoint (several endpoints, none
    %% closed), else `none'; the token is given back when the worker ends without a
    %% result. Tried is how many times the entry was sent and failed before this send
    %% (0 for a first send): a timeout is charged to the breaker on a first send only,
    %% except a probe's, which is always charged (guardian_charge/5).
    %% Never a frame: those stay in the hold table.
    guardian_pids   :: #{pid() => {binary(), pos_integer(), non_neg_integer(), boolean(),
                                   reference(), guardian_ticket(), non_neg_integer()}},
    %% HA WS-4 4.1 — the trust-zone/region cluster id this gateway belongs to
    %% (agents are pinned to one cluster, ADR-2002 §7). Stamped onto every
    %% StreamStatusNotification so the server's routing directory can record
    %% which cluster owns an agent's live stream. Read once at init; a
    %% pre-WS-4 build has no such config and the env default (<<"default">>)
    %% keeps a single-cluster deployment's id stable and non-empty.
    cluster_id      :: binary(),
    %% OWNER-RESTART (#5695): who waits for a key to settle, i.e. to have no
    %% event held and no send in flight (notify_settled/4). A restarted agent
    %% owner registers here after casting its predecessor's DISCONNECTED, and
    %% presents the session to the server again only once that notice is done,
    %% so the server never sees the DISCONNECTED after the re-registration.
    settle_waiters = #{} :: #{yuzu_gw_notify_queue:key() => [reference() | pid()]},
    %% NOTIFY-ACK (#5695): the retry set of notices the server answered
    %% acknowledged=false, by store key (at most one entry per key, at most
    %% notify_pending_max entries); the keys whose backoff ended, in order (an
    %% entry no longer `ready' is skipped when popped); the resend workers in
    %% flight (at most ?MAX_UNACKED_INFLIGHT); the keys whose resend in flight a
    %% newer event superseded (its result is dropped); the size last reported
    %% on the gauge; and the backoff settings.
    notify_unacked = #{} :: #{yuzu_gw_notify_queue:key() => unacked()},
    notify_unacked_ready = queue:new() :: queue:queue(yuzu_gw_notify_queue:key()),
    notify_unacked_pids = #{} :: #{pid() => yuzu_gw_notify_queue:key()},
    notify_unacked_cancelled = #{} :: #{yuzu_gw_notify_queue:key() => true},
    notify_unacked_reported = 0 :: non_neg_integer(),
    unacked_base_ms = ?DEFAULT_UNACKED_BASE_MS :: pos_integer(),
    unacked_max_ms = ?DEFAULT_UNACKED_MAX_MS :: pos_integer(),
    unacked_disc_window_ms = ?DEFAULT_UNACKED_DISC_WINDOW_MS :: non_neg_integer(),
    %% The slow phase (#6059 stopgap): its two settings, the entries in it
    %% (kept by slow_in/2 and slow_out/2 as entries enter and leave the retry
    %% set) and the last count reported.
    unacked_slow_after_ms = ?DEFAULT_UNACKED_SLOW_AFTER_MS :: non_neg_integer(),
    unacked_slow_max_ms = ?DEFAULT_UNACKED_SLOW_MAX_MS :: pos_integer(),
    notify_unacked_slow = 0 :: non_neg_integer(),
    notify_unacked_slow_reported = 0 :: non_neg_integer(),
    %% One breaker per endpoint of the upstream channel (#5648), by index. The
    %% LAST field of the record: fields are only ever appended (several tests read
    %% the record by position, and code_change/3 appends it). The cb_* fields
    %% above are the aggregate over these.
    eps = #{} :: #{pos_integer() => #ep{}},
    %% The Guardian hold (see "Guardian forwards: the hold"; fields appended after
    %% eps, as the others were). gq: the per-agent retry index over the entries of
    %% the supervisor-owned hold table (ids and attempts only, never a frame).
    %% gwin_max: the configured in-flight limit (guardian_forward_max_inflight,
    %% at most MAX_GUARDIAN_INFLIGHT); gwin: the live drain window, 1 to gwin_max.
    %% gfails: answered-error counts by Seq (kept in memory only). glast_ok_ms:
    %% when any upstream call last succeeded (monotonic ms: a heartbeat, a notify, a
    %% registration or a Guardian forward; set by record_result/3, the one place a
    %% success is recorded, and by a delivered forward), for the attempt limit.
    %% gtimer: the one backoff timer, as {Due, TimerRef}.
    gq = yuzu_gw_guardian_queue:new() :: yuzu_gw_guardian_queue:t(),
    gwin_max = ?MAX_GUARDIAN_INFLIGHT :: pos_integer(),
    gwin = ?MAX_GUARDIAN_INFLIGHT :: pos_integer(),
    gfails = #{} :: #{pos_integer() => pos_integer()},
    glast_ok_ms = undefined :: undefined | integer(),
    gtimer = undefined :: undefined | {integer(), reference()},
    %% gsweep: a self-sent guardian_sweep_continue is in flight (the one sweep chain);
    %% gdrain_cont: a self-sent guardian_drain_continue is in flight (the one chain
    %% of the dequeue-side expiry). Each is set when its message is sent and cleared
    %% when it is handled, so a tick or a drain never starts a second chain.
    gsweep = false :: boolean(),
    gdrain_cont = false :: boolean(),
    %% The attempt limit's corroboration (memory only; see guardian_retry/8). gfirst:
    %% Seq => {AgentId, the monotonic ms of that entry's first failed try} for every
    %% held entry that has failed once (an agent's head only, so one per agent while
    %% it is failing). gdeliv: the two latest Guardian deliveries by DIFFERENT
    %% agents, newest first, as [{Ms, AgentId}], so "the latest delivery by an agent
    %% other than A" is one comparison.
    gfirst = #{} :: #{pos_integer() => {term(), integer()}},
    gdeliv = [] :: [{integer(), term()}],
    %% The monotonic ms of the last sweep of the owed rows (undefined before the first),
    %% so the tick sweeps them every OWED_SWEEP_MS and not every second.
    gowed_swept_ms = undefined :: undefined | integer(),
    %% The Seqs with a weak charged try after their first (memory only; see
    %% guardian_retry/8): an entry not in it retires as poison, one in it as attempts (both
    %% are returned and owed: the label is for diagnosis, #10803).
    gweak = #{} :: #{pos_integer() => true},
    %% What the signal tick keeps between ticks (memory only; see yuzu_gw_guardian_signal):
    %% the replays in the air, the holds' stamps and the agents' silent counts.
    gsig = yuzu_gw_guardian_signal:new() :: yuzu_gw_guardian_signal:state()
}).

%%%===================================================================
%%% API
%%%===================================================================

start_link() ->
    gen_server:start_link({local, ?SERVER}, ?MODULE, [], []).

%% @doc Forward a RegisterRequest to the C++ server, with the default caller
%% budget (upstream_call_timeout_ms). See proxy_register/2.
-spec proxy_register(map()) -> {ok, term()} | {error, term()}.
proxy_register(RegisterReq) ->
    proxy_register(RegisterReq, #{}).

%% @doc Forward a RegisterRequest to the C++ server. The `ok' payload is
%% whatever the gRPC client handed back: a RegisterResponse map, but a caller
%% must not assume it (an OK with no DATA frame is not a map).
%%
%% The RPC runs in the CALLING process (the gRPC request's own runner), never
%% inside this gen_server, under a `register' permit from
%% yuzu_gw_upstream_regulator; see "Proxied calls" in the module doc. Opts:
%%   deadline  monotonic ms by which the caller needs the answer (the agent's
%%             grpc-timeout); default now + upstream_call_timeout_ms.
%% Errors, besides the server's own answer:
%%   circuit_open          the breaker is open (no permit asked for)
%%   {overloaded, Ms}      the register wait queue is full, or so long that the
%%                         call could not be made in time; Ms is when to return
%%   overloaded            the same, with no time to return yet (no registration
%%                         has been timed)
%%   deadline              the deadline passed while waiting for a permit, or
%%                         too little of it was left to make the call
%%   stopping              a planned stop is in progress
%%   upstream_unavailable  this process or the regulator is not running
%% Never exits the caller and never puts the request in an exit reason.
-spec proxy_register(map(), map()) -> {ok, term()} | {error, term()}.
proxy_register(RegisterReq, Opts) ->
    %% A live registration is never retried on another endpoint (it mints a
    %% session and can spend a single-use enrollment token): no failover.
    proxied_call('ProxyRegister', register, RegisterReq, maps:remove(failover, Opts)).

%% @doc Forward an InventoryReport to the C++ server; see proxy_inventory/2.
-spec proxy_inventory(map()) -> {ok, map()} | {error, term()}.
proxy_inventory(InventoryReport) ->
    proxy_inventory(InventoryReport, #{}).

%% @doc Forward an InventoryReport to the C++ server, under an `inventory'
%% permit, like proxy_register/2 (same options, same errors).
-spec proxy_inventory(map(), map()) -> {ok, map()} | {error, term()}.
proxy_inventory(InventoryReport, Opts) ->
    %% Idempotent: the server resolves the session from its directory, so any
    %% replica answers it. Retried once on another closed endpoint.
    proxied_call('ProxyInventory', inventory, InventoryReport, Opts#{failover => true}).

%% @doc Notify C++ server about agent stream connect/disconnect.
-spec notify_stream_status(binary(), binary() | undefined, connected | disconnected, binary(),
                            binary()) -> ok.
notify_stream_status(AgentId, SessionId, Event, PeerAddr, StreamHomeId) ->
    gen_server:cast(?SERVER, {notify_stream_status, AgentId, SessionId, Event, PeerAddr,
                               StreamHomeId}).

%% @doc Tell `Ack' (an alias or a pid) once the stream-status key {AgentId,
%% SessionId, StreamHomeId} has no event held and no send in flight: the
%% message is `{Ack, notify_settled}'. Cast after a notify_stream_status/5 from
%% the same process, it answers once that notice is retired (sent, or counted
%% lost); for a key with nothing pending it answers at once. A resend of a
%% refused notice (NOTIFY-ACK) in flight keeps the key unsettled; a refused
%% notice still waiting for its resend is cancelled (superseded) when it
%% answers, so nothing of the key is sent after it but what the caller sends
%% next (see release_settled/1). Nothing answers if
%% this process stops first: the caller bounds its own wait (OWNER-RESTART,
%% #5695; see yuzu_gw_agent's recovering state).
-spec notify_settled(binary(), binary() | undefined, binary(), reference() | pid()) -> ok.
notify_settled(AgentId, SessionId, StreamHomeId, Ack) ->
    gen_server:cast(?SERVER, {notify_settled,
                              {AgentId, ensure_binary(SessionId), StreamHomeId}, Ack}).

%% @doc Present an existing session to the server again: a ProxyRegister of the
%% stored RegisterRequest carrying SessionId as `x-yuzu-session-id', the same
%% request a registration replay makes (HA WS-4 4.4: the server adopts the
%% session if its directory still owns it or can reclaim it, and answers
%% FAILED_PRECONDITION when a different live session holds the agent). Used by
%% a restarted agent owner to re-establish its predecessor's session
%% (OWNER-RESTART, #5695). Runs in the calling process under a `register'
%% permit, with the options and errors of proxy_register/2.
-spec reregister_session(map(), binary(), map()) -> {ok, term()} | {error, term()}.
reregister_session(RegisterReq, SessionId, Opts) when is_binary(SessionId), SessionId =/= <<>> ->
    %% A re-presentation of a session the server holds is a no-op there: safe to
    %% retry once on another endpoint when the first attempt fails in a way that counts
    %% against a breaker. A stale session is answered FAILED_PRECONDITION, a request
    %% fault: not charged to any breaker and never retried.
    proxied_call('ProxyRegister', register, RegisterReq,
                 Opts#{metadata => #{<<"x-yuzu-session-id">> => SessionId}, failover => true}).

%% @doc Forward an unsolicited Guardian side-channel CommandResponse
%% (plugin="__guard__") upstream to the C++ control plane via the
%% GatewayUpstream.ForwardGuardianMessage RPC.
%%
%% Invoked from the agent gen_statem's stream_data handler. It makes no call to the upstream
%% process (a cast wakes it) and in normal operation the admit never waits. The one wait is for a
%% repair of the hold's counters (see yuzu_gw_guardian_store, "The counters"), which follows a
%% kill or an exception in the middle of an admit or delete: new admits and deletes wait at its
%% gate for the recount (164 to 252 ms at 250,000 rows). A clean tick takes no gate. The frame is admitted to the hold table (yuzu_gw_guardian_store, owned by
%% the supervisor, in the CALLING process) and the upstream is woken with a cast
%% that carries the sequence number, never the frame. An admitted frame is counted
%% accepted and stays held until it is delivered or given up (see "Guardian
%% forwards: the hold"); a refusal (too_large, queue_full, bytes_full, agent_full, peer_full, or
%% unavailable when the table does not exist) is counted at once, on the counter its
%% reason has in the give-up table (yuzu_gw_guardian), and never evicts a held entry. AgentId is gateway-asserted by the caller (the agent's
%% bound stream identity) and is NEVER taken from the forwarded frame.
-spec forward_guardian_message(binary(), map()) -> ok.
forward_guardian_message(AgentId, ResponseFrame) ->
    forward_guardian_message(AgentId, ResponseFrame, #{}).

%% @doc forward_guardian_message/2 for a session that stamps its own session id and peer
%% address on the held entry (`#{session => Id, peer => Addr}'); a refusal at admission is
%% the session's own give-up and marks the agent for that session.
-spec forward_guardian_message(binary(), map(), yuzu_gw_guardian_store:origin()) -> ok.
forward_guardian_message(AgentId, ResponseFrame, Origin) ->
    %% The accepted count and the wake-up run INSIDE the admit's reservation (admit_with/5): a
    %% session killed between the row and the cast leaves a dead reservation, the tick's repair
    %% finds it and indexes the row (guardian_reindex_unqueued/2). Done after the admit had
    %% returned, a kill there would leave no reservation at all, and a held row the queue lacks.
    Held = fun(Seq) ->
                   %% Counted before the wake-up, so accepted is never behind delivered.
                   telemetry:execute([yuzu, gw, guardian, forward_accepted], #{count => 1}, #{}),
                   gen_server:cast(?SERVER, {guardian_wake, Seq, AgentId})
           end,
    case yuzu_gw_guardian_store:admit_with(AgentId, ResponseFrame, Origin,
                                           erlang:monotonic_time(millisecond), Held) of
        {ok, _Seq} ->
            ok;
        {error, Reason} ->
            log_guardian_refusal(AgentId, Reason),
            yuzu_gw_guardian:give_up(AgentId, Reason, 1, Origin#{from => session})
    end.

%% A frame over the size cap is a fault of that agent's build or a hostile peer, so
%% it warns (at most once a second, with a count of the lines held back); every other
%% refusal is a full hold, which the counters and the gauges already show.
log_guardian_refusal(AgentId, too_large) ->
    yuzu_gw_safe_call:warn_limited(guardian_forward_too_large,
                                   "Refused a guardian message for ~s: its payload is over ~b bytes "
                                   "or the whole frame is over ~b bytes",
                                   [yuzu_gw_env:log_text(AgentId),
                                    yuzu_gw_guardian_store:max_payload_bytes(),
                                    yuzu_gw_guardian_store:max_frame_bytes()]);
log_guardian_refusal(AgentId, Reason) ->
    logger:debug("Refused to hold a guardian message for ~s (~p)",
                 [yuzu_gw_env:log_text(AgentId), Reason]).

%% @doc Replay the registrations of the sessions the server reported as
%% unknown in a BatchHeartbeat response (#1197).
%%
%% Fire-and-forget (cast), called by yuzu_gw_heartbeat_buffer once per flush
%% and so never blocking it. `ok' means handed over, not replayed: the ids are
%% dropped when the circuit is open, when this node does not hold the session,
%% when the agent is already queued, when the session was replayed within the
%% guard window, and when the queue is full. The heartbeat buffer already
%% bounds the list (at most 4096 binaries of 1 to 64 bytes); the cast handler
%% bounds it again: a non-list is ignored and only the first 4096 ids are used.
-spec replay_sessions([binary()]) -> ok.
replay_sessions(SessionIds) ->
    replay_sessions(SessionIds, #{}).

%% @doc As replay_sessions/1, with what the verdict was an answer to: `batch',
%% the number of heartbeats in the BatchHeartbeat request, and `truncated', the
%% server's unknown_session_ids_truncated, and `unknown', its
%% directory_unknown_session_count (#9214). They are the evidence that decides
%% whether the server lost its state and every agent is replayed (see the
%% module doc); without them only the listed sessions are.
-spec replay_sessions([binary()], #{batch => non_neg_integer(), truncated => boolean(),
                              unknown => non_neg_integer()}) -> ok.
replay_sessions(SessionIds, Verdict) when is_map(Verdict) ->
    gen_server:cast(?SERVER, {replay_sessions, SessionIds, Verdict}).

%% @doc Planned stop, step one (#5695): stop taking work. From here proxied
%% calls are refused (`stopping', answered UNAVAILABLE so agents go to another
%% gateway), queued permit waiters are refused, no registration replay runs,
%% and the held-notification cap is raised by twice the sessions this node
%% holds, so the DISCONNECTED notices the stop produces are never refused.
-spec begin_stop() -> ok.
begin_stop() ->
    gen_server:call(?SERVER, begin_stop, 5000).

%% @doc Planned stop, step two (#5695): send every held notification, whatever
%% the breaker state, up to ?STOP_NOTIFY_INFLIGHT at once, until there is none
%% held or in flight, or Deadline (monotonic ms) passes. Returns the number
%% sent and the number left; what is left is counted as lost (reason
%% shutdown) and named in one log line. A failed send is not retried here.
%% Afterwards every notification is counted, not sent.
-spec last_gasp(integer()) -> #{sent := non_neg_integer(), left := non_neg_integer()}.
last_gasp(Deadline) ->
    Wait = max(0, Deadline - erlang:monotonic_time(millisecond)) + 2000,
    gen_server:call(?SERVER, {last_gasp, Deadline}, Wait).

%% @doc Query the current circuit breaker state by a call into this process.
%% The call queues behind whatever RPC the process is making, so against a slow
%% server it waits (it gives up after 5 s); /readyz reads circuit_state_now/0.
-spec circuit_state() -> closed | open | half_open.
circuit_state() ->
    gen_server:call(?SERVER, circuit_state, 5000).

%% @doc The circuit breaker state as last published by this process, read
%% without a call into it, so it answers while the process is inside a slow RPC.
%% Exits with `noproc' when this process is not running, as a call would.
-spec circuit_state_now() -> closed | open | half_open.
circuit_state_now() ->
    case {whereis(?SERVER), persistent_term:get(?CELL, undefined)} of
        {Pid, Cell} when is_pid(Pid), Cell =/= undefined ->
            case atomics:get(Cell, ?CELL_CB) of
                ?CB_OPEN      -> open;
                ?CB_HALF_OPEN -> half_open;
                _             -> closed
            end;
        _ ->
            exit({noproc, {?MODULE, circuit_state_now, []}})
    end.

%% @doc Each endpoint's breaker as last published, with its label, whether one of
%% its connections is up (`unknown' when the channel is not running) and whether
%% it is usable: its breaker is not open and, with several endpoints, a
%% connection is not known to be down. Read without a call into this process
%% (/readyz and the gauges). Exits with `noproc' when it is not running, as a
%% call would.
-spec endpoint_states() -> [#{index := pos_integer(), endpoint := binary(),
                              state := closed | open | half_open,
                              connected := boolean() | unknown, usable := boolean()}].
endpoint_states() ->
    case ep_view() of
        {N, Eps} ->
            Labels = persistent_term:get(?EP_LABELS, []),
            Conn = try yuzu_grpc_client_channel:endpoint_connected(?UPSTREAM_CHANNEL)
                   catch _:_ -> unknown
                   end,
            [begin
                 Connected = case Conn of
                                 L when is_list(L), length(L) =:= N -> lists:nth(E, L);
                                 _ -> unknown
                             end,
                 #{index => E,
                   endpoint => ep_label(E, Labels),
                   state => State,
                   connected => Connected,
                   usable => State =/= open andalso (N =:= 1 orelse Connected =/= false)}
             end || {E, State, _Gen} <- Eps];
        undefined ->
            exit({noproc, {?MODULE, endpoint_states, []}})
    end.

%% @doc The endpoints a caller that sends no breaker result (the heartbeat
%% flush) should avoid: every endpoint whose breaker is not closed, as long as
%% one is closed AND has a connection (with no such endpoint it avoids nothing,
%% as it never did while the breaker was open). Always empty with one endpoint. Never takes a probe.
-spec avoid_set() -> [pos_integer()].
avoid_set() ->
    case ep_view() of
        {N, Eps} when N > 1 ->
            %% Only a closed endpoint with a connection is somewhere to send to: avoiding
            %% every other endpoint when the closed one is down would leave the flush
            %% with nowhere to go while a half_open endpoint could still answer.
            Conn = try yuzu_grpc_client_channel:endpoint_connected(?UPSTREAM_CHANNEL)
                   catch _:_ -> unknown
                   end,
            Up = fun(E) -> case Conn of
                               L when is_list(L), length(L) =:= N -> lists:nth(E, L) =/= false;
                               _ -> true
                           end
                 end,
            case [E || {E, closed, _} <- Eps, Up(E)] of
                []     -> [];
                Closed -> [E || {E, _, _} <- Eps, not lists:member(E, Closed)]
            end;
        _ ->
            []
    end.

%% @doc The label (`host:port') of each endpoint of the upstream channel, in
%% order; one `default' when no channel is configured.
-spec endpoint_labels() -> [binary(), ...].
endpoint_labels() ->
    case yuzu_grpc_client_config:from_env() of
        {ok, Channels} ->
            case [Eps || #{name := ?UPSTREAM_CHANNEL, endpoints := Eps} <- Channels] of
                [[_ | _] = Endpoints | _] ->
                    [ep_endpoint_label(Ep)
                     || Ep <- lists:sublist(Endpoints, ?MAX_ENDPOINTS)];
                _ ->
                    [<<"default">>]
            end;
        {error, _} ->
            [<<"default">>]
    end.

ep_endpoint_label(#{host := Host, port := Port}) ->
    unicode:characters_to_binary(io_lib:format("~s:~b", [Host, Port])).

ep_label(E, Labels) when E >= 1, E =< length(Labels) -> lists:nth(E, Labels);
ep_label(E, _Labels) -> integer_to_binary(E).

%% The most Guardian forwards in flight (the window the drain starts at and regrows to):
%% guardian_forward_max_inflight, which can only lower the compile-time cap.
-spec guardian_limit() -> pos_integer().
guardian_limit() ->
    yuzu_gw_env:env_int(guardian_forward_max_inflight, ?MAX_GUARDIAN_INFLIGHT,
                        1, ?MAX_GUARDIAN_INFLIGHT).

%% @doc What the pressure sampler needs, read without a call into this process:
%% how many live Register and inventory callers wait for a permit (the
%% regulator's published counts; replays are not counted), how many messages
%% wait in this process's mailbox, and the in-flight count and limit of each
%% worker lane. `undefined' when the process is not running. See
%% yuzu_gw_upstream_pressure for what is made of it.
-spec lane_snapshot() -> undefined | #{permit_waiting := non_neg_integer(),
                                       mailbox_len := non_neg_integer(),
                                       notify_inflight := non_neg_integer(),
                                       notify_limit := pos_integer(),
                                       guardian_inflight := non_neg_integer(),
                                       guardian_limit := pos_integer()}.
lane_snapshot() ->
    case {whereis(?SERVER), persistent_term:get(?CELL, undefined)} of
        {Pid, Cell} when is_pid(Pid), Cell =/= undefined ->
            case erlang:process_info(Pid, message_queue_len) of
                {message_queue_len, Len} ->
                    #{register := #{waiting := RW}, inventory := #{waiting := IW}} =
                        yuzu_gw_upstream_regulator:snapshot(),
                    #{permit_waiting    => RW + IW,
                      mailbox_len       => Len,
                      notify_inflight   => atomics:get(Cell, ?CELL_NOTIFY),
                      notify_limit      => notify_limit(Cell),
                      guardian_inflight => atomics:get(Cell, ?CELL_GUARDIAN),
                      guardian_limit    => ?MAX_GUARDIAN_INFLIGHT};
                undefined ->
                    undefined
            end;
        _ ->
            undefined
    end.

%% Create the cell on first use and zero the lane slots on every start, so a
%% restarted process never inherits the previous one's `in an RPC'. The breaker
%% slot is not zeroed here: init/1 publishes its initial state. The term is put
%% once and kept: replacing a persistent_term makes the VM scan every process.
%% A cell with fewer slots than this module uses (one put by an older version of
%% it, still loaded in this VM) is replaced, once.
init_cell() ->
    Cell = case persistent_term:get(?CELL, undefined) of
               undefined ->
                   new_cell();
               Existing ->
                   case atomics:info(Existing) of
                       #{size := Size} when Size >= ?CELL_SLOTS -> Existing;
                       _                                        -> new_cell()
                   end
           end,
    [atomics:put(Cell, Slot, 0) || Slot <- [?CELL_IN_RPC, ?CELL_NOTIFY, ?CELL_GUARDIAN,
                                            ?CELL_CB_GEN, ?CELL_STOPPING]],
    atomics:put(Cell, ?CELL_NOTIFY_LIMIT, ?MAX_NOTIFY_INFLIGHT),
    ok.

grow_cell() ->
    case persistent_term:get(?CELL, undefined) of
        undefined ->
            ok;
        Old ->
            case atomics:info(Old) of
                #{size := Size} when Size >= ?CELL_SLOTS ->
                    ok;
                #{size := Size} ->
                    New = atomics:new(?CELL_SLOTS, [{signed, false}]),
                    [atomics:put(New, I, atomics:get(Old, I)) || I <- lists:seq(1, Size)],
                    persistent_term:put(?CELL, New),
                    ok
            end
    end.

new_cell() ->
    Cell = atomics:new(?CELL_SLOTS, [{signed, false}]),
    persistent_term:put(?CELL, Cell),
    Cell.

cell_put(Slot, Value) ->
    case persistent_term:get(?CELL, undefined) of
        undefined -> ok;
        Cell      -> atomics:put(Cell, Slot, Value)
    end.

%% The notify budget the pressure sampler compares the in-flight count with: the
%% one drain/1 applies, so "every slot drain/1 may fill is held" is what
%% saturates the lane (one slot is reserved while a replay is queued). A cell
%% that has not been written (0) reads as the full budget.
%% A cell put by an older version of this module (fewer slots) has no limit to
%% read until code_change/3 or the next start replaces it: also the full budget.
notify_limit(Cell) ->
    case atomics:info(Cell) of
        #{size := Size} when Size >= ?CELL_NOTIFY_LIMIT ->
            case atomics:get(Cell, ?CELL_NOTIFY_LIMIT) of
                0     -> ?MAX_NOTIFY_INFLIGHT;
                Limit -> Limit
            end;
        _ ->
            ?MAX_NOTIFY_INFLIGHT
    end.

%% Assign replay_queue and its length counter together.
-spec set_replay_queue(#state{}, [replay_entry()], non_neg_integer()) -> #state{}.
set_replay_queue(State, Queue, Len) ->
    State#state{replay_queue = Queue, replay_len = Len}.

%% The per-endpoint cell (#5648). init_ep_cell/1 creates it once (a fixed size,
%% never replaced) and zeroes it for this instance, then records how many
%% endpoints there are.
init_ep_cell(Labels) ->
    Cell = case persistent_term:get(?EP_CELL, undefined) of
               undefined ->
                   new_ep_cell();
               Existing ->
                   case atomics:info(Existing) of
                       #{size := ?EP_CELL_SLOTS} -> Existing;
                       _                         -> new_ep_cell()
                   end
           end,
    [atomics:put(Cell, Slot, 0) || Slot <- lists:seq(1, ?EP_CELL_SLOTS)],
    atomics:put(Cell, 1, length(Labels)),
    case persistent_term:get(?EP_LABELS, undefined) of
        Labels -> ok;
        _      -> persistent_term:put(?EP_LABELS, Labels)
    end,
    ok.

new_ep_cell() ->
    Cell = atomics:new(?EP_CELL_SLOTS, [{signed, true}]),
    persistent_term:put(?EP_CELL, Cell),
    Cell.

ep_cell_put(Slot, Value) ->
    case persistent_term:get(?EP_CELL, undefined) of
        undefined -> ok;
        Cell      -> atomics:put(Cell, Slot, Value)
    end.

%% The generation goes out first: a caller that reads half_open must not then read
%% the generation of the previous half_open.
publish_ep(E, #ep{cb_state = St, cb_gen = Gen}) ->
    ep_cell_put(?EP_GEN(E), Gen),
    ep_cell_put(?EP_STATE(E), case St of
                                  closed    -> ?CB_CLOSED;
                                  open      -> ?CB_OPEN;
                                  half_open -> ?CB_HALF_OPEN
                              end).

%% The endpoints as published: {Count, [{E, State, Gen}]}, or `undefined' when
%% this process is not running.
ep_view() ->
    case {whereis(?SERVER), persistent_term:get(?EP_CELL, undefined)} of
        {Pid, Cell} when is_pid(Pid), Cell =/= undefined ->
            case atomics:get(Cell, 1) of
                N when N >= 1, N =< ?MAX_ENDPOINTS ->
                    {N, [{E, ep_state_atom(atomics:get(Cell, ?EP_STATE(E))),
                          atomics:get(Cell, ?EP_GEN(E))} || E <- lists:seq(1, N)]};
                _ ->
                    undefined
            end;
        _ ->
            undefined
    end.

ep_state_atom(?CB_OPEN)      -> open;
ep_state_atom(?CB_HALF_OPEN) -> half_open;
ep_state_atom(_)             -> closed.

%% The probe token of endpoint E, taken by compare-and-swap: free when 0 or when
%% its holder's time has passed. `{true, Value}' for the one caller that took it,
%% Value being what it stored (its own expiry), which only it may release.
take_probe_token(E, HoldMs) ->
    case persistent_term:get(?EP_CELL, undefined) of
        undefined ->
            false;
        Cell ->
            Now = erlang:monotonic_time(millisecond),
            Cur = atomics:get(Cell, ?EP_TOKEN(E)),
            Value = Now + HoldMs,
            case (Cur =:= 0 orelse Cur =< Now)
                     andalso atomics:compare_exchange(Cell, ?EP_TOKEN(E), Cur, Value) =:= ok of
                true  -> {true, Value};
                false -> false
            end
    end.

%% Give a token back, but only if it still holds the value this caller stored: a
%% token that expired and was taken again by a newer probe is not freed by the
%% late result of the older one.
release_probe(undefined, _Value) -> ok;
release_probe(E, Value) ->
    case persistent_term:get(?EP_CELL, undefined) of
        undefined -> ok;
        Cell      -> _ = atomics:compare_exchange(Cell, ?EP_TOKEN(E), Value, 0), ok
    end.

%% The token a call's info says it holds.
release_info(#{probe := Probe} = Info) -> release_probe(Probe, maps:get(token, Info, 0));
release_info(_) -> ok.

%% The endpoint left half_open: whatever token there was means nothing now.
clear_probe(E) -> ep_cell_put(?EP_TOKEN(E), 0).

publish_breaker(closed)    -> cell_put(?CELL_CB, ?CB_CLOSED);
publish_breaker(open)      -> cell_put(?CELL_CB, ?CB_OPEN);
publish_breaker(half_open) -> cell_put(?CELL_CB, ?CB_HALF_OPEN).

%% The generation goes out first: a caller that reads half_open must not then
%% read the generation of the previous half_open.
publish_breaker(CbState, Gen) ->
    cell_put(?CELL_CB_GEN, Gen),
    publish_breaker(CbState).

%% The budget of a proxied call whose caller gave no deadline: the application
%% env key upstream_call_timeout_ms (ms, valid 100..300000, default 30000, the
%% agent's own Register deadline). Anything else logs a warning that names the
%% key and takes the default. Read on every such call.
call_timeout() ->
    yuzu_gw_env:env_int(upstream_call_timeout_ms, ?DEFAULT_CALL_TIMEOUT_MS,
                        ?MIN_CALL_TIMEOUT_MS, ?MAX_CALL_TIMEOUT_MS).

%% The longest one proxied RPC may take, whatever the caller's budget:
%% upstream_rpc_timeout_ms (default 5000, the client's own default and what
%% every proxied call had before it was configurable; valid 100..60000). A
%% caller with less time left gets what it has left (less DEADLINE_MARGIN_MS).
rpc_timeout() ->
    yuzu_gw_env:env_int(upstream_rpc_timeout_ms, ?DEFAULT_RPC_TIMEOUT_MS,
                        ?MIN_CALL_TIMEOUT_MS, ?MAX_RPC_TIMEOUT_MS).

%%%===================================================================
%%% Proxied calls (ProxyRegister, ProxyInventory) - run in the caller
%%%===================================================================

%% The caller's deadline, less the margin its answer needs to get back to the
%% agent before the agent's own deadline passes.
caller_deadline(Opts) ->
    case maps:get(deadline, Opts, undefined) of
        D when is_integer(D) -> D - ?DEADLINE_MARGIN_MS;
        _ -> erlang:monotonic_time(millisecond) + call_timeout() - ?DEADLINE_MARGIN_MS
    end.

%% Breaker state and stop flag, read from the cell without a call. `undefined'
%% when this process is not running.
proxy_gate() ->
    case {whereis(?SERVER), persistent_term:get(?CELL, undefined)} of
        {Pid, Cell} when is_pid(Pid), Cell =/= undefined ->
            case atomics:get(Cell, ?CELL_STOPPING) of
                1 -> stopping;
                _ ->
                    case atomics:get(Cell, ?CELL_CB) of
                        ?CB_OPEN -> open;
                        _        -> {pass, atomics:get(Cell, ?CELL_CB_GEN)}
                    end
            end;
        _ ->
            undefined
    end.

proxied_call(Method, Class, Request, Opts) ->
    proxied_attempt(Method, Class, Request, caller_deadline(Opts), ?STREAM_LIMIT_PAUSE_MS,
                    maps:get(metadata, Opts, #{}), maps:get(failover, Opts, false) =:= true).

proxied_attempt(Method, Class, Request, Deadline, Pause, Metadata, Failover) ->
    case proxy_gate() of
        undefined -> {error, upstream_unavailable};
        stopping  -> {error, stopping};
        open      -> {error, circuit_open};
        {pass, _} ->
            %% Stop waiting for a permit while there is still time for a useful
            %% call; a caller with less than that left is not worth a permit.
            case yuzu_gw_upstream_regulator:ask(Class, Deadline - ?MIN_USEFUL_MS) of
                {ok, Permit} ->
                    Result = try permitted_call(Method, Class, Request, Deadline, Metadata,
                                                Failover) of
                                 {unsent, Failed} ->
                                     yuzu_gw_upstream_regulator:unused(Permit),
                                     Failed;
                                 {cut_short, Failed} ->
                                     yuzu_gw_upstream_regulator:cut_short(Permit),
                                     Failed;
                                 {not_called, _} = None ->
                                     %% The time this permit was held is not the time
                                     %% a call takes; done/1 below then finds nothing.
                                     yuzu_gw_upstream_regulator:unused(Permit),
                                     None;
                                 Called ->
                                     Called
                             after yuzu_gw_upstream_regulator:done(Permit)
                             end,
                    case Result of
                        {not_called, stream_limit} ->
                            stream_limit_pause(Class, Deadline, Pause,
                                               fun(Next) ->
                                                       proxied_attempt(Method, Class, Request,
                                                                       Deadline, Next, Metadata,
                                                                       Failover)
                                               end);
                        {not_called, Why} ->
                            {error, Why};
                        _ ->
                            Result
                    end;
                {error, deadline} ->
                    drop_call(Class),
                    {error, deadline};
                {error, unavailable} ->
                    {error, upstream_unavailable};
                {error, Reason} ->
                    {error, Reason}
            end
    end.

%% gun refused the call locally (too_many_streams): the connection is at the
%% server's concurrent-stream limit, nothing was sent, and that is not a fact
%% about the upstream's health. The permit has been handed back; after a short
%% pause (so the regulator can take a lowered limit the channel just learned)
%% the caller asks for one again and waits in the regulator's queue like any
%% caller, until its deadline, which is answered `deadline' (UNAVAILABLE).
stream_limit_pause(Class, Deadline, Pause, Retry) ->
    case Deadline - ?MIN_USEFUL_MS - erlang:monotonic_time(millisecond) of
        Left when Left > Pause ->
            timer:sleep(Pause),
            Retry(min(?STREAM_LIMIT_PAUSE_MAX_MS, 2 * Pause));
        _ ->
            drop_call(Class),
            {error, deadline}
    end.

%% Holding a permit. The breaker is read again (it may have opened while the
%% caller waited), and so is the clock: a caller that has run out of time makes
%% no RPC. `{not_called, Why}' says that nothing was sent and the breaker is told
%% nothing; `{unsent, Error}' that the request could not be encoded, which the
%% breaker is told; `{cut_short, Error}' that the caller's deadline ended the
%% call before it had a full call's time. The result of a call goes to this
%% process by cast, with the endpoint it was charged to and every endpoint's
%% generation read before the call (do_rpc/6), and is returned to the caller
%% without waiting for it. A call gun refused locally for the server's stream limit is `{not_called, stream_limit}':
%% proxied_attempt/7 retries it. A failover (see do_rpc/6) casts its failed first
%% attempt too.
permitted_call(Method, Class, Request, Deadline, Metadata, Failover) ->
    case proxy_gate() of
        undefined -> {not_called, upstream_unavailable};
        stopping  -> {not_called, stopping};
        open      -> {not_called, circuit_open};
        {pass, Gen} ->
            Left = Deadline - erlang:monotonic_time(millisecond),
            case Left >= ?MIN_USEFUL_MS of
                false ->
                    drop_call(Class),
                    {not_called, deadline};
                true ->
                    Mode = #{probe => true,
                             failover => case Failover of
                                             true  -> {until, Deadline};
                                             false -> none
                                         end},
                    case do_rpc(Method, Request, Class, Metadata, min(rpc_timeout(), Left),
                                Mode) of
                        {{error, too_many_streams}, Info} ->
                            %% Not charged (nothing was sent); a failed first attempt of a
                            %% failover was charged when it failed (failover/7).
                            release_info(Info),
                            {not_called, stream_limit};
                        {{error, circuit_open}, #{ep := skip}} ->
                            {not_called, circuit_open};
                        {Result, Info} ->
                            Told = breaker_result(Result, Info),
                            report_attempts(Gen, Told, Info),
                            case Result of
                                {local_error, _}                -> {unsent, public_result(Result)};
                                _ when Told =:= caller_deadline -> {cut_short, public_result(Result)};
                                _                               -> public_result(Result)
                            end
                    end
            end
    end.

%% What the breaker is told of a proxied call: one that ran out of time because
%% its caller's deadline gave it less than a full call's time says nothing about
%% the upstream (see "Proxied calls" in the module doc).
-spec breaker_result(rpc_result(), rpc_info()) -> breaker_result().
breaker_result(Result, #{timed_out := true, timeout := Timeout}) ->
    case Timeout < full_call_ms() of
        true  -> caller_deadline;
        false -> Result
    end;
breaker_result(Result, _Info) ->
    Result.

%% The time after which an unanswered call is the upstream's fault: the RPC
%% timeout, but no more than its default, so that a timeout configured above the
%% agents' own deadline does not excuse a hung server for ever.
full_call_ms() ->
    min(rpc_timeout(), ?DEFAULT_RPC_TIMEOUT_MS).

%% Hand the call's last attempt to this process with its endpoint and fence (a
%% failed first attempt of a failover was handed over before the retry).
report_attempts(Gen, Result, Info) ->
    gen_server:cast(?SERVER, {rpc_result, Gen, Result, Info}).

%%%===================================================================
%%% gen_server callbacks
%%%===================================================================

init([]) ->
    %% cluster_id is stamped on every notification as a protobuf string, so it is
    %% converted with the unicode conversion, not list_to_binary/1 (which would
    %% truncate a code point above 127 to latin-1, not valid UTF-8). The boot
    %% check in yuzu_gw_app refuses an unrepresentable value first; this is the
    %% second line (the reason names the cause, never the value).
    case yuzu_gw_env:utf8_binary(application:get_env(yuzu_gw, cluster_id, <<"default">>)) of
        {ok, ClusterId} -> init_state(ClusterId);
        error           -> {stop, {invalid_cluster_id, app_env}}
    end.

init_state(ClusterId) ->
    %% The threshold and both timeouts are validated. A threshold of 0 would trip
    %% the breaker on the first failure; a reset timeout under the floor would make
    %% the half_open probe a near hot loop (trip_circuit doubles a tiny base).
    %% Anything outside the range warns naming the key and takes the default.
    Threshold   = yuzu_gw_env:env_int(circuit_breaker_failure_threshold, ?DEFAULT_CB_THRESHOLD,
                                      ?MIN_CB_THRESHOLD, ?MAX_CB_THRESHOLD),
    BaseTimeout = yuzu_gw_env:env_int(circuit_breaker_reset_timeout_ms, ?DEFAULT_CB_RESET_MS,
                                      ?MIN_CB_TIMEOUT_MS, ?MAX_CB_TIMEOUT_MS),
    MaxTimeout0 = yuzu_gw_env:env_int(circuit_breaker_max_reset_timeout_ms,
                                      ?DEFAULT_CB_MAX_RESET_MS,
                                      ?MIN_CB_TIMEOUT_MS, ?MAX_CB_TIMEOUT_MS),
    %% Whether the operator set a usable cap: an unset or rejected key left the
    %% default in force, and the clamp warning must not present that default as a
    %% value the operator configured.
    MaxConfigured = case application:get_env(yuzu_gw, circuit_breaker_max_reset_timeout_ms) of
                        {ok, V} when is_integer(V), V >= ?MIN_CB_TIMEOUT_MS,
                                     V =< ?MAX_CB_TIMEOUT_MS -> true;
                        _                                   -> false
                    end,
    %% The cap is never below the initial duration: trip_circuit takes the first
    %% open period from the base but caps the NEXT one, so a base above the cap
    %% would open for the base and then shorten (the default cap is 30000).
    MaxTimeout  = clamp_max_timeout(BaseTimeout, MaxTimeout0, MaxConfigured),
    ReplayJitter = yuzu_gw_env:env_int(registration_replay_start_jitter_ms,
                                       ?DEFAULT_REPLAY_JITTER_MS, 0, ?MAX_REPLAY_JITTER_MS),
    SessionGuard = yuzu_gw_env:env_int(registration_replay_session_guard_ms,
                                   ?DEFAULT_REPLAY_SESSION_GUARD_MS, 0,
                                   ?MAX_REPLAY_SESSION_GUARD_MS),
    QueueMax = yuzu_gw_env:env_int(registration_replay_queue_max,
                               ?DEFAULT_REPLAY_QUEUE_MAX, 1, ?MAX_REPLAY_QUEUE_MAX),
    NotifyPendingMax = yuzu_gw_env:env_int(notify_pending_max,
                                           default_notify_pending_max(), 1,
                                           ?MAX_NOTIFY_PENDING_MAX),
    ProbeTimeout = yuzu_gw_env:env_int(notify_probe_timeout_ms,
                                       ?DEFAULT_NOTIFY_PROBE_TIMEOUT_MS,
                                       ?MIN_NOTIFY_PROBE_TIMEOUT_MS,
                                       ?MAX_NOTIFY_PROBE_TIMEOUT_MS),
    {UnackedBase, UnackedMax, UnackedWindow, SlowAfter, SlowMax} = unacked_settings(),
    ok = warn_retired_slow_after(),
    %% The most Guardian forwards in flight: it can only LOWER the compile-time cap,
    %% which reserved_streams/0 is derived from.
    GuardianLimit = guardian_limit(),

    logger:info("Upstream client started (circuit breaker: threshold=~b, base_timeout=~bms, "
                "replay_start_jitter=~bms, replay_session_guard=~bms, replay_queue_max=~b, "
                "notify_pending_max=~b, notify_probe_timeout=~bms, cluster_id=~ts, "
                "unacknowledged notice resend=~b..~bms, disconnected window=~bms, "
                "slowed after ~bms of refusal to ~bms)",
                [Threshold, BaseTimeout, ReplayJitter, SessionGuard, QueueMax,
                 NotifyPendingMax, ProbeTimeout, ClusterId, UnackedBase, UnackedMax,
                 UnackedWindow, SlowAfter, SlowMax]),

    %% A restarted instance counts only its own workers, so the gauges start
    %% from zero here (workers of an earlier instance are unlinked and uncounted).
    emit_notify_queue(0, 0),

    ok = init_cell(),
    %% One breaker per endpoint of the upstream channel (#5648).
    Labels = endpoint_labels(),
    ok = init_ep_cell(Labels),
    %% Trap exits: terminate/2 then runs on a supervisor shutdown, and counts
    %% the notifications this process still holds (a planned stop has flushed
    %% them already; anything else loses them). The permit regulator is linked:
    %% its exit stops this process (handle_info 'EXIT').
    process_flag(trap_exit, true),
    ok = start_regulator(),

    State = #state{
        notify_pids     = #{},
        notify_pending  = yuzu_gw_notify_queue:new(NotifyPendingMax),
        notify_pending_max = NotifyPendingMax,
        notify_probe_timeout_ms = ProbeTimeout,
        cb_state        = closed,
        cb_failures     = 0,
        cb_threshold    = Threshold,
        cb_base_timeout = BaseTimeout,
        cb_max_timeout  = MaxTimeout,
        cb_cur_timeout  = BaseTimeout,
        cb_timer        = undefined,
        eps             = initial_eps(Labels, BaseTimeout),
        replay_queue    = [],
        replay_limit    = maps:get(replay, yuzu_gw_upstream_regulator:limits()),
        replay_jitter_ms = ReplayJitter,
        recent_replays  = #{},
        session_guard_ms = SessionGuard,
        replay_queue_max = QueueMax,
        guardian_pids   = #{},
        gq              = yuzu_gw_guardian_queue:new(),
        gwin_max        = GuardianLimit,
        gwin            = GuardianLimit,
        cluster_id      = ClusterId,
        unacked_base_ms = UnackedBase,
        unacked_max_ms  = UnackedMax,
        unacked_disc_window_ms = UnackedWindow,
        unacked_slow_after_ms = SlowAfter,
        unacked_slow_max_ms = SlowMax
    },
    publish_breaker(State#state.cb_state, State#state.cb_gen),
    ok = publish_all_endpoints(State),
    emit_notify_held(State),
    emit_unacked_keys(0, 0),
    erlang:send_after(?NOTIFY_HWM_TICK_MS, self(), notify_hwm_tick),
    %% Entries a restarted instance finds in the supervisor-owned hold table are
    %% indexed again; the first drain happens with the first message or tick.
    State1 = recover_guardian(State),
    emit_guardian_held(State1),
    erlang:send_after(?GUARDIAN_TICK_MS, self(), guardian_tick),
    {ok, State1}.

%% The retry-set settings from the app env: {Base, Max, DisconnectedWindow,
%% SlowAfterMs, SlowMax}, Max raised to Base and SlowMax to Max when below.
%% Read by init/1 and by code_change/3 (add_trailing_fields/1), so an upgraded
%% process uses the configured values, not the built-in defaults.
unacked_settings() ->
    Base = yuzu_gw_env:env_int(notify_unacked_retry_base_ms, ?DEFAULT_UNACKED_BASE_MS,
                               ?MIN_UNACKED_BASE_MS, ?MAX_UNACKED_BASE_MS),
    Max = max(Base,
              yuzu_gw_env:env_int(notify_unacked_retry_max_ms, ?DEFAULT_UNACKED_MAX_MS,
                                  ?MIN_UNACKED_MAX_MS, ?MAX_UNACKED_MAX_MS)),
    Window = yuzu_gw_env:env_int(notify_unacked_disconnected_window_ms,
                                 ?DEFAULT_UNACKED_DISC_WINDOW_MS, 0,
                                 ?MAX_UNACKED_DISC_WINDOW_MS),
    SlowAfter = yuzu_gw_env:env_int(notify_unacked_slow_after_ms,
                                    ?DEFAULT_UNACKED_SLOW_AFTER_MS, 0,
                                    ?MAX_UNACKED_SLOW_AFTER_MS),
    SlowMax = max(Max,
                  yuzu_gw_env:env_int(notify_unacked_slow_max_ms, ?DEFAULT_UNACKED_SLOW_MAX_MS,
                                      ?MIN_UNACKED_SLOW_MAX_MS, ?MAX_UNACKED_SLOW_MAX_MS)),
    {Base, Max, Window, SlowAfter, SlowMax}.

%% notify_unacked_slow_after (a refusal count) was replaced by
%% notify_unacked_slow_after_ms before it was released (#6077): a sys.config
%% that still sets it is told, once per start, that it has no effect.
warn_retired_slow_after() ->
    case application:get_env(yuzu_gw, notify_unacked_slow_after) of
        {ok, Value} ->
            logger:warning("notify_unacked_slow_after (~p) is no longer read: a refused "
                           "CONNECTED is slowed once notify_unacked_slow_after_ms has passed "
                           "since its first refusal (default ~b)",
                           [Value, ?DEFAULT_UNACKED_SLOW_AFTER_MS]);
        undefined ->
            ok
    end.

%% The effective cap: the configured one, or the initial duration when the cap is
%% below it. The warning names the configuration that did not take effect: the
%% configured cap when the operator set one, otherwise the default cap, said to
%% be the default (the operator never wrote that number).
clamp_max_timeout(Base, Max, _Configured) when Max >= Base ->
    Max;
clamp_max_timeout(Base, Max, true) ->
    logger:warning("circuit_breaker_max_reset_timeout_ms (~b) is below "
                   "circuit_breaker_reset_timeout_ms (~b); using ~b for both",
                   [Max, Base, Base]),
    Base;
clamp_max_timeout(Base, Max, false) ->
    logger:warning("circuit_breaker_reset_timeout_ms (~b) is above the default "
                   "circuit_breaker_max_reset_timeout_ms (~b, not set or rejected); the maximum "
                   "backoff is raised to ~b. Set circuit_breaker_max_reset_timeout_ms "
                   "to choose it.",
                   [Base, Max, Base]),
    Base.

%% The calls this process answers: circuit_state (a state read), and anything
%% else with {error, unknown_call}. ProxyRegister and ProxyInventory are not
%% calls into this process: they run in the caller (proxied_call/4), and only
%% their result comes here, by cast ({rpc_result, Gen, Result}).
handle_call(circuit_state, _From, #state{cb_state = CbState} = State) ->
    {reply, CbState, State};

handle_call(begin_stop, _From, #state{mode = running, notify_pending = Pending} = State) ->
    cell_put(?CELL_STOPPING, 1),
    _ = (catch yuzu_gw_upstream_regulator:refuse_all()),
    Sessions = yuzu_gw_registry:agent_count(),
    Cap = yuzu_gw_notify_queue:cap(Pending) + 2 * Sessions,
    logger:info("Planned stop: proxied calls refused, replay stopped, ~b session(s) held; "
                "held-notification cap raised to ~b", [Sessions, Cap]),
    State1 = case replay_active(State) of
                 true  -> abort_replay("planned stop", State);
                 false -> State
             end,
    {reply, ok, State1#state{mode = stopping, heal_replay = false,
                             notify_pending = yuzu_gw_notify_queue:set_cap(Cap, Pending),
                             notify_pending_max = Cap}};
handle_call(begin_stop, _From, State) ->
    {reply, ok, State};

handle_call({last_gasp, Deadline}, From, #state{mode = Mode} = State)
  when Mode =:= running; Mode =:= stopping ->
    Before = notify_counts(State),
    Left = max(0, Deadline - erlang:monotonic_time(millisecond)),
    Timer = erlang:send_after(Left, self(), last_gasp_deadline),
    cell_put(?CELL_STOPPING, 1),
    cell_put(?CELL_NOTIFY_LIMIT, ?STOP_NOTIFY_INFLIGHT),
    State1 = State#state{mode = flushing, flush_from = From, flush_deadline = Deadline,
                         flush_timer = Timer, flush_sent = 0},
    {noreply, report_notify_counts(Before, settle(flush_unacked(State1)))};
handle_call({last_gasp, _Deadline}, _From, State) ->
    {reply, #{sent => 0, left => 0}, State};

handle_call(_Request, _From, State) ->
    {reply, {error, unknown_call}, State}.

handle_cast({notify_stream_status, AgentId, _SessionId, Event, _PeerAddr, _Home},
            #state{mode = flushed} = State) ->
    %% After a planned stop's last gasp: nothing more is sent.
    logger:debug("Stream status notification for ~s after the planned-stop flush; "
                 "not sent", [yuzu_gw_env:log_text(AgentId)]),
    emit_notify_lost(Event, shutdown, 1),
    {noreply, State};
handle_cast({notify_stream_status, AgentId, SessionId, Event, PeerAddr0, StreamHomeId},
            #state{cluster_id = ClusterId} = State0) ->
    Before = notify_counts(State0),
    %% The peer address is the one the gateway decided when the agent registered
    %% (yuzu_gw_agent_service:register_checked/2: the TCP peer, or the address a
    %% trusted proxy vouched for, formatted by yuzu_grpc_origin; `unknown' when
    %% there is none), never a value the agent sent. It is still made encodable
    %% and bounded here, whoever the caller, before anything is built from it, so
    %% the held notification can never fail the same way on every send (see the
    %% standing invariant in the module header).
    PeerAddr = sanitize_peer_addr(AgentId, PeerAddr0),
    Notification = #{
        agent_id     => AgentId,
        session_id   => ensure_binary(SessionId),
        event        => case Event of connected -> 'CONNECTED'; disconnected -> 'DISCONNECTED' end,
        peer_addr    => PeerAddr,
        gateway_node => atom_to_binary(node(), utf8),
        %% HA WS-4 4.1 — this gateway's configured cluster id
        %% (yuzu_gw env `cluster_id` / YUZU_GW_CLUSTER_ID), so
        %% the server's routing directory can record which
        %% cluster owns this agent's live stream.
        cluster_id   => ClusterId,
        %% CC-03: advertised on every notification (connect and
        %% disconnect alike) — the server only needs to observe
        %% it once per gateway build, and sending it unconditionally
        %% avoids a connect-only special case here.
        wire_capabilities => [?WIRE_CAP_DISPATCH_TAG_V1],
        %% HA WS-4 (#4324) — opaque id minted once per
        %% session placement (by its first yuzu_gw_agent owner;
        %% a restarted owner reuses it, #5695) and passed through
        %% verbatim here on both CONNECTED and DISCONNECTED,
        %% so the server can match a DISCONNECTED to the
        %% stream home it tears down. Owners of one session are
        %% sequential, never concurrent, so this is a matching
        %% key, not a guard against a second home.
        stream_home_id => StreamHomeId
    },
    %% #4632: hold the notification instead of dropping it when no slot is free
    %% or the breaker is not closed. Latest event wins within a key (so a
    %% CONNECTED followed by a DISCONNECTED for one session sends only the
    %% DISCONNECTED); two sessions of one agent are two keys.
    Key = {AgentId, maps:get(session_id, Notification), StreamHomeId},
    %% NOTIFY-ACK: a newer event for the key supersedes a notice the server
    %% refused and that waits for a resend (a resend in flight is waited for, by
    %% per-key order, and its result is then dropped).
    #state{notify_pending = Pending} = State = cancel_unacked(Key, State0),
    %% Every send in flight (the half_open probe included) may come back to be
    %% held again (a failure is requeued), so each holds a slot back, except one
    %% for this very key: a newer event for it replaces what comes back
    %% (push_front supersedes) and must not be charged a second slot. The store
    %% therefore never exceeds notify_pending_max, given-back events included.
    Reserved = reserved_slots(Key, State),
    State1 =
        case yuzu_gw_notify_queue:put(Key, {AgentId, Notification}, Event, Reserved, Pending) of
            {new, Pending1} ->
                note_held(State#state{notify_pending = Pending1});
            {replaced, Pending1} ->
                telemetry:execute([yuzu, gw, upstream, notify_coalesced],
                                  #{count => 1}, #{}),
                State#state{notify_pending = Pending1};
            {{evicted, {EvAgent, _, _} = EvKey, _EvEvent}, Pending1} ->
                %% #5695 drop policy: the store is full and this is a
                %% DISCONNECTED, so the oldest held CONNECTED made room. A lost
                %% CONNECTED is put right by a full registration replay, armed
                %% here and run once the store has drained (heal_replay).
                logger:debug("Held CONNECTED for ~s evicted to hold a DISCONNECTED "
                             "(pending store full)", [yuzu_gw_env:log_text(EvAgent)]),
                emit_notify_lost(connected, evicted, 1),
                note_held(drop_held_unacked(EvKey, State#state{notify_pending = Pending1,
                                                               heal_replay = true}));
            {full, _Unchanged} ->
                %% HA WS-4 4.4 review fix (F2): a drop is never invisible.
                %% Admission loss: admitting the key would bring the held keys
                %% plus the sends in flight to notify_pending_max, and (for a
                %% DISCONNECTED) no CONNECTED was held to evict. A lost CONNECTED
                %% arms the healing replay; a lost DISCONNECTED cannot be put
                %% right from here (the server keeps the session until the agent
                %% registers again), which is why the cap is sized well above the
                %% fleet (see default_notify_pending_max/0).
                logger:debug("Dropping stream status notification for ~s (pending store full)",
                             [yuzu_gw_env:log_text(AgentId)]),
                telemetry:execute([yuzu, gw, upstream, notify_dropped],
                                  #{count => 1}, #{reason => <<"at_capacity">>}),
                emit_notify_lost(Event, at_capacity, 1),
                case Event of
                    connected    -> State#state{heal_replay = true};
                    disconnected -> State
                end
        end,
    {noreply, report_notify_counts(Before, settle(State1))};

%% The result of a proxied call, made in the caller's process. It counts
%% against the breaker like any call, but only under the generation the caller
%% read before its RPC and never while the breaker is open: a result from before
%% the breaker last moved says nothing about the upstream now (and on_success/
%% on_failure have no clause for an open breaker).
handle_cast({rpc_result, _Gen, Result, Info}, State) when is_map(Info) ->
    %% The result of a call that knows its endpoint (#5648): charged to that
    %% endpoint's breaker (or to the endpoints it was allowed to use, when it never
    %% reached a connection), and only while the endpoint is not open and its
    %% generation is the one read before the call (charge_info/4). A late timeout
    %% from before the endpoint opened, or one of a flood after it opened, is dropped.
    Before = notify_counts(State),
    {noreply, report_notify_counts(Before, settle(charge_info(Result, Info, any, State)))};
handle_cast({rpc_result, Gen, Result}, #state{cb_state = CbState, cb_gen = CbGen} = State)
  when CbState =/= open, Gen =:= CbGen ->
    %% The result of a call that does not know its endpoint (the endpoint-less
    %% message of a caller built before #5648): endpoint 1, under the aggregate fence.
    Before = notify_counts(State),
    {noreply, report_notify_counts(Before, settle(record_result(Result, State)))};
handle_cast({rpc_result, _Gen, _Result}, State) ->
    {noreply, State};

handle_cast({guardian_wake, Seq, AgentId}, #state{gq = Q, gsig = Sig} = State) ->
    %% A frame was admitted to the hold table (forward_guardian_message/2). A Seq the
    %% index already holds (a recovery scan found it first) is a duplicate and changes
    %% nothing; a Seq already delivered or expired is found gone at dequeue.
    %% This is the highest-rate message of an outage, so it does the queue put and
    %% the Guardian drain only, not settle/1: a wake changes nothing the notify drain,
    %% the replay pump, the end of a last gasp or the settle waiters look at (they read
    %% the notify store, the notify and replay workers, the replay queue and the
    %% breaker, none of which a wake touches), and each of those runs after the event
    %% that does change its outcome.
    Before = notify_counts(State),
    {_, Q1} = yuzu_gw_guardian_queue:put(AgentId, Seq, 0, erlang:monotonic_time(millisecond), Q),
    %% The frame's time is kept for an agent whose replay is out, so its timeout is given
    %% longer while it is still sending (one lookup in a map that holds only those agents;
    %% it answers nothing).
    Sig1 = yuzu_gw_guardian_signal:note_frame(AgentId, Seq, Sig),
    {noreply, report_notify_counts(Before, drain_guardian(State#state{gq = Q1, gsig = Sig1}))};

handle_cast({replay_sessions, SessionIds}, State) ->
    handle_cast({replay_sessions, SessionIds, #{}}, State);
handle_cast({replay_sessions, _SessionIds, _Verdict}, #state{mode = Mode} = State)
  when Mode =/= running ->
    {noreply, State};
handle_cast({replay_sessions, SessionIds0, Verdict}, State) ->
    Before = notify_counts(State),
    %% replay_sessions/1,2 are exported, so this boundary bounds its own input
    %% (the heartbeat buffer's cap is not the only caller's guarantee): a
    %% non-list is ignored, a list is cut to ?MAX_REPLAY_SESSION_IDS before it
    %% is counted, dropped or queued; the verdict facts are read with defaults.
    case bound_session_ids(SessionIds0) of
        invalid ->
            logger:debug("Registration replay: ignoring a verdict that is not a list"),
            {noreply, State};
        SessionIds ->
            State1 = replay_verdict(SessionIds, verdict_facts(Verdict), State),
            {noreply, report_notify_counts(Before, settle(State1))}
    end;

handle_cast(replay_registrations, #state{mode = Mode} = State) when Mode =/= running ->
    {noreply, State};
handle_cast(replay_registrations, #state{replay_walk = Walk} = State) when Walk =/= idle ->
    %% Gate 7 UP-5: a full replay is already pending or walking. Reseeding it on
    %% every trigger restarted it from zero each time, and at fleet scale it
    %% never finished. The running walk completes; if the upstream went away
    %% again, the walk is aborted when the breaker opens.
    logger:debug("Registration replay: a full replay is already running; ignoring the trigger"),
    {noreply, State};
handle_cast(replay_registrations, State) ->
    %% A full replay asked for by hand (nothing in the gateway sends this since
    %% a breaker recovery stopped replaying; an operator can, from a remote
    %% shell). Idle: start a full walk of the registry after the start jitter.
    %% The walk reads the table when it runs, so an agent that disconnected
    %% meanwhile is already gone and is not replayed. A targeted replay already
    %% queued (a verdict) keeps running; the walk is pumped after it.
    {noreply, start_full_replay(manual, State)};

handle_cast({notify_settled, Key, Ack}, #state{settle_waiters = W} = State) ->
    Before = notify_counts(State),
    %% release_settled/1 can cancel a retry-set entry: report the gauge.
    {noreply, report_notify_counts(
                Before,
                release_settled(State#state{settle_waiters = W#{Key => [Ack | maps:get(Key, W, [])]}}))};

handle_cast(_Msg, State) ->
    {noreply, State}.

%% The start jitter of a full replay has passed: fix the agents table (so the
%% chunked walk is a safe traversal while agents come and go) and start
%% pumping. An absent table (the registry is restarting) is no replay.
handle_info(replay_start, #state{replay_walk = {pending, _, Trigger}} = State) ->
    Before = notify_counts(State),
    State1 =
        try
            true = ets:safe_fixtable(?AGENTS_TABLE, true),
            Rows = ets:info(?AGENTS_TABLE, size),
            case Rows of
                0 ->
                    ets:safe_fixtable(?AGENTS_TABLE, false),
                    logger:info("Registration replay: no agents to re-proxy"),
                    State#state{replay_walk = idle};
                _ ->
                    logger:info("Registration replay: re-proxying ~b agent(s) upstream", [Rows]),
                    telemetry:execute([yuzu, gw, upstream, registration_replay_triggered],
                                      #{count => 1}, #{trigger => Trigger}),
                    start_replay_clock(State#state{replay_walk = {walking, start, Rows}})
            end
        catch error:badarg ->
            logger:warning("Registration replay: registry unavailable; not replayed"),
            State#state{replay_walk = idle}
        end,
    {noreply, report_notify_counts(Before, settle(State1))};
handle_info(replay_start, State) ->
    {noreply, State};

%% What a replay worker did. Only a worker this process still tracks counts;
%% the breaker is moved only under the generation it was spawned with and
%% never while open (see the rpc_result cast).
handle_info({replay_done, Pid, Gen, Outcome}, #state{replay_pids = RPids} = State)
  when is_map_key(Pid, RPids) ->
    Before = notify_counts(State),
    {{_AgentId, SessionId}, RPids1} = maps:take(Pid, RPids),
    State1 = replay_outcome(Outcome, SessionId, Gen, State#state{replay_pids = RPids1}),
    {noreply, report_notify_counts(Before, settle(State1))};
handle_info({replay_done, _Pid, _Gen, _Outcome}, State) ->
    {noreply, State};

%% The last gasp's deadline: whatever is left is counted and the stop goes on.
handle_info(last_gasp_deadline, #state{mode = flushing} = State) ->
    {noreply, end_flush(State)};
handle_info(last_gasp_deadline, State) ->
    {noreply, State};

%% A Guardian worker is linked to this process (so it cannot outlive it), and exits
%% are trapped: its end arrives here, once, as its only notice. One that ended with no
%% result is held again once and then given up (guardian_worker_died/4); one already
%% answered (or killed at its deadline) only frees its slot.
handle_info({'EXIT', Pid, _Reason}, #state{guardian_pids = GPids} = State)
  when is_map_key(Pid, GPids) ->
    Before = notify_counts(State),
    {{AgentId, Seq, Attempts, Reported, TRef, Ticket, _Tried}, GPids1} = maps:take(Pid, GPids),
    _ = erlang:cancel_timer(TRef),
    State0 = State#state{guardian_pids = GPids1},
    State1 = case Reported of
                 false -> guardian_release(Ticket),
                          guardian_worker_died(AgentId, Seq, Attempts, State0);
                 true  -> State0
             end,
    {noreply, report_notify_counts(Before, settle(State1))};

%% Exits are trapped (see init/1) only so terminate/2 runs; an exit signal is
%% otherwise obeyed as if it were not trapped. The regulator is this process's
%% own: if it goes, this process goes, and the supervisor restarts both. A
%% parent's exit is handled by gen_server itself.
handle_info({'EXIT', _Pid, normal}, State) ->
    {noreply, State};
handle_info({'EXIT', Pid, Reason}, State) ->
    case whereis(yuzu_gw_upstream_regulator) of
        Pid -> {stop, {regulator_exit, redact_reason(Reason)}, State};
        _   -> {stop, Reason, State}
    end;

%% Rotate the high-water mark: the previous minute's peak is kept for one more
%% minute, so a scrape anywhere in that window sees it.
handle_info(notify_hwm_tick, #state{notify_pending = Pending, notify_hwm_cur = Cur} = State) ->
    erlang:send_after(?NOTIFY_HWM_TICK_MS, self(), notify_hwm_tick),
    State1 = State#state{notify_hwm_prev = Cur,
                         notify_hwm_cur = yuzu_gw_notify_queue:size(Pending)},
    emit_notify_held(State1),
    {noreply, State1};

handle_info(idle_probe_tick, State) ->
    Before = notify_counts(State),
    {noreply, report_notify_counts(Before, settle(State))};
handle_info(circuit_half_open, State) ->
    %% A timer message that names no endpoint: endpoint 1.
    handle_info({circuit_half_open, 1}, State);
handle_info({circuit_half_open, E}, #state{eps = Eps} = State) when is_map_key(E, Eps) ->
    logger:info("Circuit breaker: open -> half_open (allowing probe RPC)~s", [ep_tag(E, State)]),
    emit_circuit_state(E, <<"half_open">>, State),
    %% The only entry into half_open, so the only place a generation moves: the
    %% endpoint's, and (update_ep/3) the aggregate's when the aggregate enters
    %% half_open too. A held notification is sent as the probe (drain/1).
    Before = notify_counts(State),
    State1 = update_ep(E, fun(Ep) ->
                                  Ep#ep{cb_state = half_open, cb_timer = undefined,
                                        cb_gen = Ep#ep.cb_gen + 1}
                          end, State),
    {noreply, report_notify_counts(Before, settle(State1))};
handle_info({circuit_half_open, _E}, State) ->
    {noreply, State};

%% The result of the half_open probe worker. A result from any pid but the
%% recorded probe (a duplicate, or one that was already resolved) is ignored.
handle_info({notify_probe_result, Pid, Gen, Result},
            #state{notify_probe = #{pid := Pid}} = State) ->
    %% A result that names no endpoint: endpoint 1.
    handle_info({notify_probe_result, Pid, Gen, Result, undefined}, State);
handle_info({notify_probe_result, Pid, Gen, Result, Info},
            #state{notify_probe = #{pid := Pid}} = State) ->
    Before = notify_counts(State),
    State1 = resolve_probe(Gen, Result, Info, State),
    {noreply, report_notify_counts(Before, settle(State1))};
handle_info({notify_probe_result, _Pid, _Gen, _Result}, State) ->
    {noreply, State};
handle_info({notify_probe_result, _Pid, _Gen, _Result, _Info}, State) ->
    {noreply, State};

%% The probe worker ended with no result (killed): the same as an error, once.
handle_info({'DOWN', MonRef, process, Pid, Reason},
            #state{notify_probe = #{pid := Pid, mref := MonRef, gen := Gen,
                                    event := {AgentId, _Notification}} = Probe} = State) ->
    %% Without this line the only trace of a killed probe is the half_open -> open
    %% warning. The reason is redacted (a crash reason can carry the payload).
    logger:warning("Notify probe worker for ~s exited without a result: ~p",
                   [yuzu_gw_env:log_text(AgentId), redact_reason(Reason)]),
    Before = notify_counts(State),
    State1 = resolve_probe(Gen, {error, worker_down}, probe_info(Probe), State),
    {noreply, report_notify_counts(Before, settle(State1))};

%% The probe's deadline (notify_probe_timeout_ms), the gateway's own bound on how
%% long a half_open probe can hold the held store: the worker is killed and the
%% probe fails as any failed probe does (the event is given back, the breaker
%% reopens with the longer backoff, the next half_open cycle sends a new probe).
%% Only the probe currently recorded, under its own generation, is acted on: the
%% timer is cancelled when the probe resolves, but a message already delivered by
%% then (or one for an earlier probe) is ignored. A result that is already in the
%% mailbox wins over the deadline, so a probe that answered just in time is not
%% requeued; a result sent after this check is ignored like any result of a
%% probe that is no longer recorded (the event is then sent a second time).
handle_info({notify_probe_timeout, Pid, Gen},
            #state{notify_probe = #{pid := Pid, gen := Gen, event := {AgentId, _}} = Probe,
                   notify_probe_timeout_ms = Timeout} = State) ->
    receive
        {notify_probe_result, Pid, _ResultGen, _Result} = Reported ->
            handle_info(Reported, State);
        {notify_probe_result, Pid, _ResultGen2, _Result2, _Info} = Reported2 ->
            handle_info(Reported2, State)
    after 0 ->
        exit(Pid, kill),
        logger:warning("Notify probe worker for ~s did not answer within ~bms and was "
                       "killed; the notification is held again",
                       [yuzu_gw_env:log_text(AgentId), Timeout]),
        Before = notify_counts(State),
        State1 = resolve_probe(Gen, {error, probe_timeout}, probe_info(Probe), State),
        {noreply, report_notify_counts(Before, settle(State1))}
    end;
handle_info({notify_probe_timeout, _Pid, _Gen}, State) ->
    {noreply, State};

%% What a stream-status notification worker got from the server.
%%
%% The event: ok retires it; a request fault (the server says the notification
%% itself is wrong) or a local encode exception retires it as lost (`rejected':
%% sending it again would be answered the same way); any other failure gives it
%% back at the head of the store, whatever the breaker state (#5695: a failed
%% send used to be neither requeued nor counted), unless a newer event for the
%% key is held meanwhile (then that one wins, counted as coalesced). An OK
%% answer with acknowledged=false (`unacknowledged') is not delivered: the
%% notice goes to the retry set (settle_unacked/5). The slot is freed by the
%% worker's 'DOWN'.
%%
%% The breaker: it counts like a call made from this process, but only while
%% closed AND under the generation the worker was started in (as a proxied
%% call is fenced by the generation its caller read, rpc_result): the workers
%% in flight when it opened or half-opened answer into a circuit they no longer
%% belong to, even once it has closed again (Gate 8 #4: a slow notice from
%% before an open/half_open/closed cycle must not count against the recovered
%% circuit), and the half_open probe (notify_probe_result, resolved by
%% generation), not a late answer, decides when it closes. record_result/2 has
%% no clause for an open breaker, and leaves the breaker as it is for an
%% `unacknowledged' answer. The notice itself is settled the same way whatever
%% its generation.
handle_info({notify_result, Pid, Result}, State) ->
    %% A result that names no endpoint: endpoint 1.
    handle_info({notify_result, Pid, Result, undefined}, State);
handle_info({notify_result, Pid, Result, Info}, #state{notify_pids = Pids} = State) ->
    Before = notify_counts(State),
    case maps:find(Pid, Pids) of
        {ok, {Key, Class, Event, Gen}} ->
            State1 = settle_notify(Key, Class, Event, Result,
                                   State#state{notify_pids = Pids#{Pid := resolved}}),
            State2 = case {State1#state.mode, Info} of
                         {flushing, _} ->
                             count_flushed(Result, State1);
                         {_, undefined} ->
                             case {State1#state.cb_state, State1#state.cb_gen} of
                                 {closed, Gen} -> record_result(Result, State1);
                                 _             -> State1
                             end;
                         {_, _} ->
                             %% Only an endpoint that is closed and has not moved since the
                             %% worker was started (its generation is the snapshot).
                             charge_info(Result, Info, closed, State1)
                     end,
            {noreply, report_notify_counts(Before, settle(State2))};
        _ ->
            {noreply, State}
    end;

handle_info({'DOWN', _MonRef, process, Pid, Reason},
            #state{replay_pids = RPids} = State) when is_map_key(Pid, RPids) ->
    %% A replay worker that ended without reporting (it crashed or was killed):
    %% nothing is known about the upstream, so the breaker is not touched.
    Before = notify_counts(State),
    {{AgentId, SessionId}, RPids1} = maps:take(Pid, RPids),
    logger:warning("Registration replay worker for ~s exited without a result: ~p",
                   [yuzu_gw_env:log_text(AgentId), redact_reason(Reason)]),
    emit_replay_outcome(failed, 1),
    State1 = State#state{replay_pids = RPids1,
                         recent_replays = maps:remove(SessionId, State#state.recent_replays)},
    {noreply, report_notify_counts(Before, settle(State1))};
handle_info({guardian_result, Pid, Result}, State) ->
    %% A result that names no endpoint: it decides the entry and feeds no breaker.
    handle_info({guardian_result, Pid, Result, undefined}, State);
handle_info({guardian_result, Pid, Result, Info}, #state{guardian_pids = GPids} = State) ->
    %% A Guardian forward worker's answer, sent before it exits (so ahead of its
    %% DOWN). It decides the entry's fate and is charged to the breaker of the
    %% endpoint it went to (guardian_answered/5).
    case maps:find(Pid, GPids) of
        {ok, {_AgentId, _Seq, _Attempts, false, TRef, _Ticket, _Tried}} = Found ->
            _ = erlang:cancel_timer(TRef),
            {noreply, guardian_answered(Pid, Found, Result, Info, State)};
        _ ->
            {noreply, State}
    end;
%% The gateway's deadline on a worker ran out: the worker is killed and the send is
%% classed as a timeout (held again, the drain window halves). Its exit, which frees
%% its slot, follows as an 'EXIT' with the entry already answered. A worker that
%% answered first is already marked and is left alone. A result that the worker sent
%% just before the deadline and that is still in the mailbox is used instead of the
%% timeout: the send finished, and a timeout would count it as failed.
handle_info({timeout, TRef, {guardian_deadline, Pid}}, #state{guardian_pids = GPids} = State) ->
    case maps:find(Pid, GPids) of
        {ok, {AgentId, _Seq, _Attempts, false, TRef, _Ticket, _Tried}} = Found ->
            exit(Pid, kill),
            receive
                {guardian_result, Pid, Late, LateInfo} ->
                    {noreply, guardian_answered(Pid, Found, Late, LateInfo, State)};
                {guardian_result, Pid, Late} ->
                    {noreply, guardian_answered(Pid, Found, Late, undefined, State)}
            after 0 ->
                logger:warning("Guardian forward worker for ~s passed its deadline and was killed",
                               [yuzu_gw_env:log_text(AgentId)]),
                %% No endpoint is known (the worker never answered): the entry counts as
                %% a timeout and no breaker is charged.
                Result = {error, {?GRPC_STATUS_BIN_DEADLINE_EXCEEDED, <<"gateway deadline">>}},
                {noreply, guardian_answered(Pid, Found, Result, undefined, State)}
            end;
        _ ->
            {noreply, State}
    end;
handle_info({'DOWN', _MonRef, process, Pid, _Reason}, #state{notify_pids = Pids} = State) ->
    %% A finished notify worker (a Guardian worker is linked, not monitored: see its
    %% 'EXIT' clause). A notify worker that died before reporting crashed (or was
    %% killed): its event is lost and counted (`crashed'), not given back, because a
    %% payload that crashes the worker would crash every retry. A freed notify slot is
    %% refilled from the pending store at once, and a replay held back for notify
    %% headroom may continue.
    Before = notify_counts(State),
    State0 = case maps:find(Pid, Pids) of
                 {ok, {Key, Class, _Event, _Gen}} ->
                     emit_notify_lost(Class, crashed, 1),
                     {Retry, S} = take_unacked_attempt(Key, State),
                     retry_ended(Retry, lost),
                     S;
                 _ ->
                     State
             end,
    State1 = forget_unacked_pid(Pid, State0#state{notify_pids = maps:remove(Pid, Pids)}),
    {noreply, report_notify_counts(Before, settle(State1))};

%% The backoff of a held Guardian forward ended: only the timer the state still
%% waits on counts (a replaced one is ignored); the drain after it sends what is due.
handle_info({timeout, TRef, guardian_due}, #state{gtimer = {_, TRef}} = State) ->
    Before = notify_counts(State),
    {noreply, report_notify_counts(Before, settle(State#state{gtimer = undefined}))};

%% Once a second: start the expiry of held forwards that outlived the TTL (a no-op
%% while a sweep chain is already running), report the hold's gauges, and drain as a
%% safety net (a drain also follows every result and every breaker move).
handle_info(guardian_tick, State) ->
    Before = notify_counts(State),
    %% A repair means a session or this process was killed inside an admit or a delete: a
    %% killed admit may have left a held row no wake-up will ever name, so index what the
    %% queue lacks before the sweep looks at the table.
    State00 = case guardian_settle_counters() of
                  {repaired, HighWater} -> guardian_reindex_unqueued(State, HighWater);
                  _                     -> State
              end,
    State0 = guardian_sweep_start(State00),
    State1 = guardian_owed_sweep(State0),
    State2 = guardian_signal_tick(State1),
    emit_guardian_held(State2),
    emit_guardian_owed(),
    erlang:send_after(?GUARDIAN_TICK_MS, self(), guardian_tick),
    {noreply, report_notify_counts(Before, settle(State2))};

%% The next slice of a sweep that did not finish in one (see guardian_sweep_start/1).
handle_info(guardian_sweep_continue, State) ->
    {noreply, guardian_sweep_step(State#state{gsweep = false})};

%% The drain stopped in the middle of clearing expired entries (see
%% guardian_drain_loop/3): go on.
handle_info(guardian_drain_continue, State) ->
    Before = notify_counts(State),
    {noreply, report_notify_counts(Before, drain_guardian(State#state{gdrain_cont = false}))};

%% NOTIFY-ACK: the backoff of a refused notice ended. Only the timer the entry
%% still waits on counts (a cancelled or re-armed entry ignores an old one).
handle_info({timeout, TRef, {notify_unacked_due, Key}}, #state{notify_unacked = U} = State) ->
    case maps:find(Key, U) of
        {ok, #{status := {waiting, TRef}} = Entry} ->
            Before = notify_counts(State),
            State1 = unacked_due(Key, Entry, State),
            {noreply, report_notify_counts(Before, settle(State1))};
        _ ->
            {noreply, State}
    end;

handle_info(_Info, State) ->
    {noreply, State}.

%%%===================================================================
%%% Registration replay workers
%%%===================================================================

%% One replay, in its own monitored process: wait for a `replay' permit (live
%% registrations are served first), then re-verify that the agent is still
%% here under the queued session, read its stored request, re-proxy it, and act
%% on the answer. The breaker part of the result goes back to this process in
%% {replay_done, Pid, Gen, Outcome}, sent before the worker exits, so it is in
%% the mailbox before the 'DOWN'.
%%   Outcome: skipped (gone, re-registered, no stored request, or no permit),
%%            registry_unavailable, or {sent, Kind, BreakerResult}.
spawn_replay({AgentId, SessionId, Req0}, #state{cb_gen = Gen, replay_pids = RPids} = State) ->
    Server = self(),
    Snap = snap_of(State),
    {Pid, _Mon} = spawn_monitor(fun() ->
        Outcome = replay_one(AgentId, SessionId, Req0, Snap),
        Server ! {replay_done, self(), Gen, Outcome}
    end),
    State#state{replay_pids = RPids#{Pid => {AgentId, SessionId}}}.

replay_one(AgentId, SessionId, Req0, Snap) ->
    Deadline = erlang:monotonic_time(millisecond) + ?REPLAY_PERMIT_WAIT_MS,
    replay_attempt(AgentId, SessionId, Req0, Snap, Deadline, ?STREAM_LIMIT_PAUSE_MS).

%% A replay gun refused locally for the server's stream limit (too_many_streams)
%% asks for a permit again after a pause, as a proxied call does
%% (stream_limit_pause/4); the breaker does not see it.
replay_attempt(AgentId, SessionId, Req0, Snap, Deadline, Pause) ->
    case yuzu_gw_upstream_regulator:ask(replay, Deadline) of
        {ok, Permit} ->
            Outcome = try replay_permitted(AgentId, SessionId, Req0, Snap)
                      after yuzu_gw_upstream_regulator:done(Permit)
                      end,
            case Outcome of
                stream_limit ->
                    case Deadline - erlang:monotonic_time(millisecond) > Pause of
                        true ->
                            timer:sleep(Pause),
                            replay_attempt(AgentId, SessionId, Req0, Snap, Deadline,
                                           min(?STREAM_LIMIT_PAUSE_MAX_MS, 2 * Pause));
                        false ->
                            skipped
                    end;
                _ ->
                    Outcome
            end;
        {error, _} ->
            skipped
    end.

%% HA WS-4 4.4 (#4246 #6): re-verify liveness right before replaying. By the
%% time an entry's turn comes the agent may have disconnected, or reconnected
%% under a brand-new session (register_agent/6 overwrites its row); replaying
%% the queued session in either case would present an orphaned session the
%% server must not adopt. The `{ok, {Pid, SessionId}}' clause matches only when
%% the CURRENT local session still equals the queued one.
replay_permitted(AgentId, SessionId, Req0, Snap) ->
    case yuzu_gw_registry:lookup_local_session(AgentId) of
        {ok, {Pid, SessionId}} ->
            case stored_request(SessionId, Req0) of
                {ok, Req} ->
                    replay_send(AgentId, Pid, SessionId, Req, Snap);
                none ->
                    logger:debug("Registration replay: skipping ~s (no stored request)",
                                 [yuzu_gw_env:log_text(AgentId)]),
                    skipped
            end;
        {error, unavailable} ->
            %% The registry's tables are gone (its process died; it is a sibling
            %% under one_for_one): nothing queued can be re-verified.
            registry_unavailable;
        _ ->
            logger:debug("Registration replay: skipping ~s (no longer live locally, or "
                         "reconnected under a different session, since it was queued)",
                         [yuzu_gw_env:log_text(AgentId)]),
            skipped
    end.

%% The request to replay: the one a verdict entry carries, or for a walk entry
%% the one the registry holds for the session now. An empty request (an agent
%% registered without one) is nothing to send.
stored_request(_SessionId, Req) when is_map(Req), map_size(Req) > 0 ->
    {ok, Req};
stored_request(SessionId, walk) when is_binary(SessionId) ->
    case yuzu_gw_registry:entries_for_sessions([SessionId]) of
        [{_AgentId, SessionId, Req}] when is_map(Req), map_size(Req) > 0 -> {ok, Req};
        _ -> none
    end;
stored_request(_SessionId, _Req) ->
    none.

%% Re-proxy one stored request and classify the answer (the three-way branch
%% of HA WS-4 4.4: an adopt, the stale/zombie refusal, any other failure).
%% Carries the agent's EXISTING session id as `x-yuzu-session-id' (HA WS-4
%% 4.1), so the server treats it as a re-announce of that session instead of
%% minting a new one on every upstream reconnect.
replay_send(AgentId, Pid, SessionId, RegisterReq, Snap) ->
    {Result, Info} = do_rpc_replay('ProxyRegister', RegisterReq, register, SessionId, Snap),
    %% A replay is idempotent, so a failed attempt was retried once on another
    %% closed endpoint (do_rpc/6), which charged the failed one before the retry; the
    %% outcome carries the last.
    with_info(replay_sent(AgentId, Pid, SessionId, Result), Info).

%% The outcome of a replay with the call's endpoint info appended (a result that
%% is not `{sent, ...}' has no breaker verdict to carry).
with_info({sent, Kind, BreakerResult}, Info) -> {sent, Kind, BreakerResult, Info};
with_info(Other, Info) ->
    release_info(Info),
    Other.

replay_sent(AgentId, Pid, SessionId, Result) ->
    case Result of
        {error, circuit_open} ->
            %% Not sent. With several endpoints the call is refused while no endpoint is
            %% closed and a half_open one's probe is out (or all are open): wait and ask
            %% again like a stream limit, bounded by the replay deadline, instead of
            %% consuming the entry as failed. With one endpoint it is a failure, as ever.
            case ep_view() of
                {N, Eps} when N > 1 ->
                    %% Wait only while an endpoint is not open (closed, or half_open with its
                    %% probe out): with every endpoint open nothing will decide soon, and a
                    %% replay that slept to its deadline would hold a slot for nothing.
                    case lists:any(fun({_, St, _}) -> St =/= open end, Eps) of
                        true  -> stream_limit;
                        false -> {sent, failed, Result}
                    end;
                _ ->
                    {sent, failed, Result}
            end;
        {error, too_many_streams} ->
            %% Not sent: the connection is at the server's stream limit
            %% (replay_attempt/5 waits and asks again).
            stream_limit;
        {local_error, {Class, Why}} ->
            %% The stored request could not be encoded here, so nothing was
            %% sent: no verdict about the upstream (record_result/2
            %% ignores it).
            logger:warning("Registration replay: ~s could not be encoded (~p:~p); "
                           "skipped without touching the circuit breaker",
                           [yuzu_gw_env:log_text(AgentId), Class, Why]),
            {sent, failed, Result};
        {ok, #{accepted := false} = Response} ->
            %% The server answered OK but did not install the session (a rejected
            %% enrollment). Re-announcing a session the server never installed
            %% would be rejected again, and the next verdict would replay it
            %% again, so tear down this agent's stream: the agent registers again
            %% by itself and follows its own outcome. An authoritative answer, so
            %% a breaker SUCCESS. A MISSING `accepted' key still means accepted.
            %% The reason is the server's text, cut before it is logged.
            logger:warning("Registration replay: ~s was not accepted by the server (~s); "
                           "disconnecting so the agent follows its own registration path",
                           [yuzu_gw_env:log_text(AgentId), reject_reason_for_log(Response)]),
            yuzu_gw_agent:disconnect(Pid),
            {sent, rejected, {ok, Response}};
        {ok, #{session_id := <<>>} = Response} ->
            %% The server opened no session (it sent a recorded certificate again:
            %% yuzu_gw_agent_service:register_upstream/4), so there is none to
            %% adopt: as above, the agent registers again by itself. A certificate
            %% in the answer is dropped: a replay has no Register call to answer.
            logger:warning("Registration replay: the server opened no session for ~s; "
                           "disconnecting so the agent registers again",
                           [yuzu_gw_env:log_text(AgentId)]),
            yuzu_gw_agent:disconnect(Pid),
            {sent, rejected, {ok, Response}};
        {ok, Response} when is_map(Response) ->
            %% HA WS-4 4.4: the server adopts the presented session on success;
            %% read it from the response rather than assume.
            AdoptedSession = maps:get(session_id, Response,
                                      maps:get(<<"session_id">>, Response, SessionId)),
            logger:debug("Registration replay: re-proxied ~s (adopted session ~s)",
                         [yuzu_gw_env:log_text(AgentId), yuzu_gw_env:log_text(AdoptedSession)]),
            %% The agent re-sends its own CONNECTED: this converges the
            %% server's session: a ProxyRegister that installed a fresh
            %% AgentSession wiped its gateway_node / wire_capabilities /
            %% stream_home_id (a replay of a session the replica already holds
            %% keeps them, and the re-announce is then harmless).
            yuzu_gw_agent:reannounce(Pid, AdoptedSession),
            {sent, adopted, {ok, Response}};
        {ok, _NotAMap} ->
            %% An OK with no decoded response: the server never answered the
            %% registration, a replay FAILURE. Neither body nor session logged.
            logger:warning("Registration replay: ~s got an upstream answer that is "
                           "not a response message", [yuzu_gw_env:log_text(AgentId)]),
            {sent, failed, {error, malformed_response}};
        {error, {Status, _Message}} when Status =:= ?GRPC_STATUS_BIN_FAILED_PRECONDITION ->
            %% The presented session was superseded by a DIFFERENT, LIVE session
            %% server-side: a stale replay, not an outage. Authoritative, so a
            %% breaker SUCCESS (a run of stale replays after a reconnect storm
            %% must not trip it). The sanctioned recovery is an agent-driven
            %% reconnect: tear down this agent's stream.
            logger:warning("Registration replay: ~s's presented session was superseded - "
                           "forcing a fresh reconnect", [yuzu_gw_env:log_text(AgentId)]),
            yuzu_gw_agent:disconnect(Pid),
            {sent, superseded, {ok, superseded}};
        {error, Reason} ->
            logger:warning("Registration replay: ~s failed: ~p",
                           [yuzu_gw_env:log_text(AgentId), Reason]),
            {sent, failed, Result}
    end.

%% Account for one finished replay worker.
replay_outcome({sent, Kind, BreakerResult, Info}, SessionId, _Gen, State) when is_map(Info) ->
    emit_replay_outcome(Kind, 1),
    telemetry:execute([yuzu, gw, upstream, registration_replay],
                      #{replayed => 1, queue_depth => replay_depth(State)}, #{}),
    _ = SessionId,
    %% Charged to the endpoint that answered, under the generations the worker was
    %% started with (charge_info/4): never against an endpoint that is open.
    charge_info(BreakerResult, Info, any, State);
replay_outcome({sent, Kind, BreakerResult}, SessionId, Gen,
               #state{cb_state = CbState, cb_gen = CbGen} = State) ->
    emit_replay_outcome(Kind, 1),
    %% Gate 7 sre OBS-4: `replayed' counts this re-proxy attempt (any outcome),
    %% queue_depth lets an operator see a replay that never drains.
    telemetry:execute([yuzu, gw, upstream, registration_replay],
                      #{replayed => 1, queue_depth => replay_depth(State)}, #{}),
    _ = SessionId,
    case CbState =/= open andalso Gen =:= CbGen of
        true  -> record_result(BreakerResult, State);
        false -> State
    end;
replay_outcome(skipped, SessionId, _Gen, #state{recent_replays = Recent} = State) ->
    %% Nothing was sent, so the session is not "recently replayed".
    emit_replay_outcome(skipped, 1),
    emit_queue_depth(replay_depth(State)),
    State#state{recent_replays = maps:remove(SessionId, Recent)};
replay_outcome(registry_unavailable, SessionId, _Gen, #state{recent_replays = Recent} = State) ->
    State1 = State#state{recent_replays = maps:remove(SessionId, Recent)},
    abort_replay("registry unavailable", State1).

terminate(_Reason, #state{notify_pending = Pending, notify_pids = Pids} = State) ->
    %% Whatever is still held, in flight or waiting for a resend goes with this
    %% process. A planned stop has flushed it already (last_gasp/1); a crash or a
    %% shutdown without one loses it: counted, and named in one line, never sent
    %% from here (the supervisor gives this callback 5 s, no place for RPCs).
    Held = held_by_class(Pending),
    InFlight = [C || {_K, C, _E, _G} <- maps:values(Pids)],
    [emit_notify_lost(C, shutdown, N) || {C, N} <- Held],
    [emit_notify_lost(C, shutdown, 1) || C <- InFlight],
    Unacked = drop_unacked(State),
    case lists:sum([N || {_, N} <- Held]) + length(InFlight) + Unacked of
        0 -> ok;
        Lost -> logger:warning("Upstream client stopping with ~b stream-status notification(s) "
                               "not sent", [Lost])
    end,
    log_held_guardian(),
    kill_guardian_workers(State),
    stop_regulator(),
    ok;
terminate(_Reason, _State) ->
    log_held_guardian(),
    stop_regulator(),
    ok.

%% A worker is linked, so an abnormal stop takes it down already; this covers a stop
%% with reason `normal', which a link does not carry. Its entry stays marked in
%% flight in the table, and a restart sends it again.
kill_guardian_workers(#state{guardian_pids = GPids}) ->
    _ = [exit(Pid, kill) || Pid <- maps:keys(GPids)],
    ok.

%% Held Guardian forwards are not counted lost here: they live in the table the
%% supervisor owns, which survives this process, and a restart sends them again. A
%% planned stop of the node does not send them in this release, and the node's end
%% takes the table with it.
log_held_guardian() ->
    case held_guardian_count() of
        0 -> ok;
        N -> logger:warning("Upstream client stopping with ~b held guardian forward(s): "
                            "they stay in the hold table and are sent again if this process "
                            "restarts, and are lost with the node", [N])
    end.

%% The permit regulator belongs to this process: started (linked) by init/1 and
%% stopped by terminate/2, so a restart of this process restarts it, and a crash
%% of either takes the other with it. A regulator still registered from an
%% earlier instance that is going down (the link signal is on its way) is waited
%% for briefly, then stopped: this instance owns the name.
start_regulator() ->
    case yuzu_gw_upstream_regulator:start_link() of
        {ok, _Pid} ->
            ok;
        {error, {already_started, Old}} ->
            Mon = erlang:monitor(process, Old),
            receive
                {'DOWN', Mon, process, Old, _} -> ok
            after 1000 ->
                logger:warning("Upstream permit regulator of an earlier instance still "
                               "running; stopping it"),
                exit(Old, kill),
                receive {'DOWN', Mon, process, Old, _} -> ok end
            end,
            {ok, _} = yuzu_gw_upstream_regulator:start_link(),
            ok
    end.

stop_regulator() ->
    case whereis(yuzu_gw_upstream_regulator) of
        undefined -> ok;
        Pid       -> unlink(Pid),
                     catch gen_server:stop(Pid, shutdown, 5000),
                     ok
    end.

code_change(_OldVsn, State, _Extra) ->
    %% A cell put by an older version has fewer slots than this one writes:
    %% replace it with one that keeps the old slots.
    ok = grow_cell(),
    {ok, upgrade_gsig(add_trailing_fields(State))}.

%% A state from before OWNER-RESTART and NOTIFY-ACK (#5695) lacks the fields
%% they appended to the record, in this order: settle_waiters, then the retry
%% set (notify_unacked .. unacked_disc_window_ms), then its slow phase
%% (unacked_slow_after_ms .. notify_unacked_slow_reported). Each missing one is
%% appended: the retry and slow-phase settings as configured (unacked_settings/0,
%% the same app-env reads as init/1), everything else empty. Then
%% (settle_upgraded/1), as init/1 does, the slow max is raised to the retry max
%% the state ends up with (an older state keeps the retry max it started with);
%% every entry already in the retry set without a `slow' flag gets one, by the
%% rule a refusal settled now would apply (a CONNECTED first refused
%% unacked_slow_after_ms or more ago is slow, a DISCONNECTED never; an entry
%% without `refusals' counts as refused once); and the slow-phase count is
%% recomputed from those flags, so slow_out/2 later takes out exactly what was
%% counted. The entry's waiting backoff is left as it is: the flag decides the
%% delay from the next refusal on. Any other shape is returned as it is (an
%% entry without the flag reads as not slow on the way in and out alike). This
%% only keeps the upgraded process from crashing on a field it cannot find;
%% the gateway ships no relup.
add_trailing_fields(State) when is_tuple(State), element(1, State) =:= state ->
    {Base, Max, Window, SlowAfter, SlowMax} = unacked_settings(),
    Defaults = [#{},                                %% settle_waiters
                #{}, queue:new(), #{}, #{}, 0,      %% notify_unacked .. _reported
                Base, Max, Window,
                SlowAfter, SlowMax, 0, 0,
                #{},                                %% eps (#5648), filled by settle_upgraded/1
                yuzu_gw_guardian_queue:new(),       %% gq .. gdrain_cont: the Guardian hold
                ?MAX_GUARDIAN_INFLIGHT, ?MAX_GUARDIAN_INFLIGHT, #{}, undefined, undefined,
                false, false,                       %% gsweep, gdrain_cont
                #{}, [],                            %% gfirst, gdeliv
                undefined,                          %% gowed_swept_ms
                #{},                                %% gweak
                yuzu_gw_guardian_signal:new()],     %% gsig
    Missing = record_info(size, state) - tuple_size(State),
    case Missing > 0 andalso Missing =< length(Defaults) of
        true  -> settle_upgraded(list_to_tuple(tuple_to_list(State) ++
                                               lists:nthtail(length(Defaults) - Missing,
                                                             Defaults)));
        false -> State
    end;
add_trailing_fields(State) ->
    State.

%% A state from before the Guardian acks has a shorter signal state inside `gsig'.
upgrade_gsig(#state{gsig = Sig} = State) ->
    State#state{gsig = yuzu_gw_guardian_signal:upgrade(Sig)};
upgrade_gsig(State) ->
    State.

settle_upgraded(#state{eps = Eps} = State) when map_size(Eps) =:= 0 ->
    %% A state from before the per-endpoint breakers (#5648): one endpoint, the
    %% breaker it already had (the aggregate fields are its state), and the
    %% endpoint cells this version reads.
    %% Endpoint 1 carries the breaker the process already had; every other endpoint
    %% of the channel starts closed, so the endpoint cell and the channel agree on
    %% the count and no result names an endpoint this state lacks.
    Labels = endpoint_labels(),
    Ep1 = #ep{label = hd(Labels), cb_state = State#state.cb_state,
              cb_failures = State#state.cb_failures, cb_gen = State#state.cb_gen,
              cb_cur_timeout = State#state.cb_cur_timeout, cb_timer = State#state.cb_timer},
    NewEps = (initial_eps(Labels, State#state.cb_base_timeout))#{1 => Ep1},
    ok = init_ep_cell(Labels),
    Upgraded = State#state{eps = NewEps},
    ok = publish_all_endpoints(Upgraded),
    settle_upgraded(Upgraded);
settle_upgraded(#state{unacked_max_ms = Max, unacked_slow_max_ms = SlowMax,
                       unacked_slow_after_ms = SlowAfter, notify_unacked = Unacked} = State) ->
    Now = erlang:monotonic_time(millisecond),
    Flagged = maps:map(fun(_Key, Entry) -> flag_upgraded(Entry, Now, SlowAfter) end, Unacked),
    Slow = maps:fold(fun(_Key, Entry, N) ->
                             case is_slow(Entry) of
                                 true  -> N + 1;
                                 false -> N
                             end
                     end, 0, Flagged),
    State#state{unacked_slow_max_ms = max(Max, SlowMax), notify_unacked = Flagged,
                notify_unacked_slow = Slow}.

flag_upgraded(#{slow := _} = Entry, _Now, _SlowAfter) ->
    Entry;
flag_upgraded(Entry, Now, SlowAfter) ->
    Entry#{refusals => maps:get(refusals, Entry, 1),
           slow => slow_now(maps:get(class, Entry, connected), maps:get(first, Entry, Now),
                            Now, SlowAfter)}.

%% @doc What a crash report and sys:get_status/1 show of this process.
%%
%% The replay queue holds every queued agent's stored RegisterRequest
%% verbatim (enrollment_token, machine_certificate, csr_pem), and the state
%% printed whole would put those credentials in the log, once per queued
%% agent. So this callback shows:
%%   - the state as a map of its scalar fields, with replay_queue,
%%     recent_replays, replay_pids and notify_pids replaced by their sizes
%%     (replay_queue_len, recent_replays_size, replay_inflight,
%%     notify_inflight: notify_pids holds the events in flight), the held
%%     store by its length and the walk by its phase; a state that is not the
%%     record, or a queue or
%%     stamp field of the wrong type, shows as '$redacted', so this callback
%%     cannot itself crash (OTP would then print the raw message);
%%   - the last message without the request it carries. A call arrives as
%%     {'$gen_call', From, Msg} and a cast as {'$gen_cast', Msg}; both
%%     wrappers are handled, as is the bare Msg;
%%   - the reason with every term inside it replaced by '$redacted' (only
%%     atoms survive), and any stacktrace in it with each frame's argument
%%     list cut to its length;
%%   - the debug log (sys:log) as its length, kept a list (the OTP report
%%     callback iterates it).
%% Only the reports are affected: sys:get_state/1 still returns the real record.
%%
%% NOT covered by this callback, because OTP prints them from raw data outside
%% it: the process mailbox (the `messages:' line of the proc_lib crash report),
%% the exception line of that report, the stacktrace gen_server appends to its
%% own terminate report after calling this callback, and the `reason' of the
%% supervisor report. Those are redacted by yuzu_gw_crash_redact, a logger
%% primary filter that yuzu_gw_app installs on start and removes on stop; it
%% reuses redact_reason/1, redact_why/1 and redact_stack/1 below. It is NOT in
%% place when this module is used without the application (a test, a shell):
%% there a crash report of yuzu_gw_upstream is sensitive, treat it as such.
%% do_rpc/4 keeps the request out of exceptions raised by the RPC itself.
-spec format_status(map()) -> map().
format_status(Status) ->
    maps:map(fun(state, State)   -> redact_state(State);
                (message, Msg)   -> redact_message(Msg);
                (reason, Reason) -> redact_reason(Reason);
                (log, Log)       -> redact_log(Log);
                (_Key, Value)    -> Value
             end, Status).

redact_state(#state{replay_queue = Queue, recent_replays = Recent,
                    notify_pending = Pending, notify_probe = Probe, notify_pids = NPids,
                    replay_pids = RPids, replay_walk = Walk,
                    notify_unacked = U, notify_unacked_ready = UReady,
                    notify_unacked_pids = UPids, notify_unacked_cancelled = UCancelled,
                    guardian_pids = GPids, gfails = GFails, gfirst = GFirst} = State)
  when is_list(Queue), is_map(Recent), is_map(RPids), is_map(NPids),
       is_map(U), is_map(UPids), is_map(UCancelled), is_map(GPids), is_map(GFails),
       is_map(GFirst) ->
    Fields = maps:from_list(lists:zip(record_info(fields, state),
                                      tl(tuple_to_list(State)))),
    %% The retry set holds held events (session ids, peer addresses) and keys:
    %% sizes only, like the pending store.
    %% The Guardian hold shows as counts: its index holds agent ids and its workers'
    %% map names the entry each carries; the frames are in the supervisor's table.
    (maps:without([replay_queue, recent_replays, notify_pending, notify_probe,
                   replay_pids, replay_walk, notify_pids, settle_waiters, notify_unacked,
                   notify_unacked_ready, notify_unacked_pids, notify_unacked_cancelled,
                   guardian_pids, gq, gfails, gtimer, gfirst, gdeliv, gweak, gsig],
                  Fields))#{
        guardian_inflight => map_size(GPids),
        guardian_held => guardian_index_size(maps:get(gq, Fields, undefined)),
        guardian_answered_counts => map_size(GFails),
        guardian_failing_agents => map_size(GFirst),
        guardian_replay_reserved => case Fields of
                                        #{gsig := Sig} -> guardian_replay_reserved(Sig);
                                        _              -> 0
                                    end,
        settle_waiters => case Fields of
                              #{settle_waiters := W} when is_map(W) -> map_size(W);
                              _ -> '$redacted'
                          end,
        notify_unacked_len => map_size(U),
        notify_unacked_ready_len => queue_len(UReady),
        notify_unacked_inflight => map_size(UPids),
        notify_unacked_cancelled_len => map_size(UCancelled),
        notify_inflight => map_size(NPids),
        replay_queue_len => length(Queue),
        replay_inflight => map_size(RPids),
        replay_walk => case Walk of idle -> idle; _ -> element(1, Walk) end,
        recent_replays_size => map_size(Recent),
        notify_pending_len => notify_pending_len(Pending),
        notify_probe_held => Probe =/= undefined};
redact_state(_Other) ->
    '$redacted'.

%% The Guardian index shown as a count; '$redacted' for a value that is not one.
guardian_replay_reserved(Sig) ->
    try yuzu_gw_guardian_signal:reserved(Sig)
    catch error:_ -> 0
    end.

guardian_index_size(Q) ->
    try yuzu_gw_guardian_queue:size(Q)
    catch error:_ -> '$redacted'
    end.

%% The pending store is shown as a count; the held events carry session ids and
%% peer addresses. A value that is not the store shows as '$redacted', so this
%% callback stays total.
notify_pending_len(Pending) ->
    try yuzu_gw_notify_queue:size(Pending)
    catch error:_ -> '$redacted'
    end.

%% The length of a queue, or '$redacted' for a value that is not one.
queue_len(Q) ->
    try queue:len(Q)
    catch error:_ -> '$redacted'
    end.

%% The messages that carry a request, an inventory report, session ids, a peer
%% address or a guardian frame; anything else is shown as is.
redact_message({proxy_register, _Req})            -> {proxy_register, '$redacted'};
redact_message({proxy_inventory, _Report})        -> {proxy_inventory, '$redacted'};
redact_message({replay_sessions, _Ids})           -> {replay_sessions, '$redacted'};
redact_message({replay_sessions, _Ids, Verdict})  -> {replay_sessions, '$redacted', Verdict};
redact_message({forward_guardian_message, AgentId, _Frame}) ->
    {forward_guardian_message, AgentId, '$redacted'};
redact_message({guardian_wake, Seq, AgentId}) ->
    {guardian_wake, Seq, AgentId};
redact_message({guardian_result, Pid, _Result}) ->
    {guardian_result, Pid, '$redacted'};
redact_message({guardian_result, Pid, _Result, _Info}) ->
    {guardian_result, Pid, '$redacted', '$redacted'};
redact_message({notify_settled, _Key, _Ack})      -> {notify_settled, '$redacted', '$redacted'};
redact_message({notify_stream_status, AgentId, _SessionId, Event, _PeerAddr, _Home}) ->
    {notify_stream_status, AgentId, '$redacted', Event, '$redacted', '$redacted'};
redact_message({'$gen_call', From, Msg})          -> {'$gen_call', From, redact_message(Msg)};
redact_message({'$gen_cast', Msg})                -> {'$gen_cast', redact_message(Msg)};
redact_message(Msg)                               -> Msg.

%% An exit reason is an atom, or {Why, Stack} for an error. Why is kept only
%% when it is an atom, or a tuple whose first element is an atom (shown as
%% {Atom, '$redacted'}: {badmatch, Value} carries the value); any other
%% term becomes '$redacted'.
-spec redact_reason(term()) -> term().
redact_reason(Reason) when is_atom(Reason) -> Reason;
redact_reason({Why, Stack})                -> {redact_why(Why), redact_stack(Stack)};
redact_reason(_Other)                      -> '$redacted'.

-spec redact_why(term()) -> term().
redact_why(Why) when is_atom(Why) -> Why;
redact_why(Why) when is_tuple(Why), tuple_size(Why) > 0, is_atom(element(1, Why)) ->
    {element(1, Why), '$redacted'};
redact_why(_Other) -> '$redacted'.

%% A stacktrace frame prints its ARGUMENT LIST when the error was raised with
%% one (function_clause, undef, error(Reason, Args)); keep the arity only. A
%% frame that is not one of the two stacktrace shapes becomes '$redacted'.
-spec redact_stack(term()) -> term().
redact_stack(Stack) when is_list(Stack) ->
    [redact_frame(Frame) || Frame <- Stack];
redact_stack(_Other) ->
    '$redacted'.

redact_frame({M, F, Args, Loc}) when is_list(Args) -> {M, F, length(Args), redact_loc(Loc)};
redact_frame({M, F, Arity, Loc}) when is_integer(Arity) -> {M, F, Arity, redact_loc(Loc)};
redact_frame({Fun, Args, Loc}) when is_function(Fun), is_list(Args) ->
    {Fun, length(Args), redact_loc(Loc)};
redact_frame({Fun, Arity, Loc}) when is_function(Fun), is_integer(Arity) ->
    {Fun, Arity, redact_loc(Loc)};
redact_frame(_Other) ->
    '$redacted'.

%% Only file and line survive: an error_info entry can carry the offending term.
redact_loc(Loc) when is_list(Loc) ->
    [Item || {Key, _} = Item <- Loc, Key =:= file orelse Key =:= line];
redact_loc(Loc) when is_atom(Loc) ->
    Loc;
redact_loc(_Other) ->
    '$redacted'.

%% The report callback iterates the log, so it stays a list: one marker
%% entry carrying the count (an empty list if the value is not a list).
redact_log(Log) when is_list(Log) -> [{log_entries_redacted, length(Log)}];
redact_log(_Other)                 -> [].

%%%===================================================================
%%% Proxied calls dropped for their deadline
%%%===================================================================

%% A proxied call that was not sent because its caller's deadline passed while
%% it waited for a permit, or left too little time to make it. Counted in the
%% caller's process. The event feeds
%% yuzu_gw_upstream_calls_dropped_total{rpc_name} in yuzu_gw_telemetry.
drop_call(Rpc) ->
    telemetry:execute([yuzu, gw, upstream, call_dropped],
                      #{count => 1}, #{rpc_name => atom_to_binary(Rpc, utf8)}).

%%%===================================================================
%%% Circuit breaker logic
%%%===================================================================

%% @doc Record the result of an RPC against endpoint 1 and update its breaker:
%% what a result that names no endpoint (an old-shape result) is charged to.
record_result(Result, State) ->
    record_result(Result, 1, State).

%% @doc Record the result of an RPC against the breaker of endpoint E.
%%
%% A success never starts a registration replay (#5695): a recovery says the
%% upstream answers again, not that it lost what it knew. The server's heartbeat
%% verdict says that (replay_verdict/3).
%%
%% A call that ended because its connection was lost counts once per connection
%% (see the module doc): the first result naming a connection is a failure, any
%% later one naming the same connection is ignored.
record_result({ok, _}, E, State) ->
    %% The one place an upstream success is recorded (every call path ends here when
    %% its breaker accepts the result): the Guardian attempt limit reads it as the
    %% node's health (guardian_healthy/2).
    ep_success(E, State#state{glast_ok_ms = erlang:monotonic_time(millisecond)});
record_result({error, {connection_lost, Conn}}, E, #state{cb_lost_conns = Lost} = State)
  when is_pid(Conn) ->
    case lists:member(Conn, Lost) of
        true  -> State;
        false -> ep_failure(E, State#state{cb_lost_conns =
                                               lists:sublist([Conn | Lost], ?MAX_LOST_CONNS)})
    end;
record_result({error, {Status, _Message}}, _E, State) when ?IS_REQUEST_FAULT(Status) ->
    %% The server answered that the request itself was wrong: a fact about the
    %% request, not about the upstream. Neither a failure (it would open the
    %% breaker on a request that says nothing about the upstream) nor a success (it would
    %% reset real failures, and a closed breaker's success after failures
    %% triggers a replay): the state is untouched.
    State;
record_result({error, {?GRPC_STATUS_BIN_UNAUTHENTICATED, ?REREGISTRATION_REFUSAL_MESSAGE}},
              _E, State) ->
    %% WP01: the server's uniform refusal of a re-registration that shows no proof of the agent's
    %% identity (--agent-reregistration-proof=enforce). The server answered and is healthy: this is
    %% a fact about ONE caller, so it neither fails the breaker (five refusals in a row, or a
    %% consumed-token retry loop, would open it for the whole gateway) nor recovers it. Matched on
    %% the exact message only: any other UNAUTHENTICATED (the gateway-peer guard refusing THIS
    %% gateway) is a real upstream fault and still counts below.
    State;
record_result({error, _}, E, State) ->
    ep_failure(E, State);
record_result(caller_deadline, _E, State) ->
    %% The caller's deadline ended the call early (breaker_result/2): no failure,
    %% and no answer either, so no proof of recovery.
    State;
record_result({local_error, _}, _E, State) ->
    %% The request could not be encoded here and never left the gateway: not a
    %% fact about the upstream, so neither a success nor a failure.
    State;
record_result(unacknowledged, _E, State) ->
    %% NOTIFY-ACK: the server answered a notification acknowledged=false. It
    %% answered, so it is not failing; it did not record the notice, so this is
    %% no proof of recovery either (it must not wipe out real failures, nor
    %% close a half_open breaker): the state is untouched.
    State.

%% @doc Whether a result counts against the breaker as a failure (the clauses of
%% record_result/3 that call ep_failure/2). A connection lost counts, whether or
%% not the connection was already counted: it is a failure of the call.
-spec is_breaker_failure(term()) -> boolean().
is_breaker_failure({error, too_many_streams}) -> false;
is_breaker_failure({error, {connection_lost, Conn}}) when is_pid(Conn) -> true;
is_breaker_failure({error, {Status, _Message}}) when ?IS_REQUEST_FAULT(Status) -> false;
is_breaker_failure({error, {?GRPC_STATUS_BIN_UNAUTHENTICATED, ?REREGISTRATION_REFUSAL_MESSAGE}}) ->
    false;
is_breaker_failure({error, _}) -> true;
is_breaker_failure(_) -> false.

%% @doc Charge a call's result to the breakers it belongs to (#5648): the endpoint
%% that answered, or every endpoint the call was allowed to use when it never
%% reached a connection (`none'; otherwise "dead + hung" never trips: the dead
%% endpoint drops out of the pick, the hung one is open and ignored, and the
%% gateway reads ready for ever). An endpoint counts the result only when it
%% passes its fence (ep_counts/4); a result that does not is dropped. The probe
%% token the call held is released whatever happens.
-spec charge_info(term(), rpc_info(), any | closed | half_open, #state{}) -> #state{}.
charge_info(Result, #{ep := Ep, targets := Targets, snap := Snap, probe := Probe} = Info, Require,
            State0) ->
    Charged = case Ep of
                  skip -> [];
                  none -> Targets;
                  E    -> [E]
              end,
    State = lists:foldl(fun(E, S) ->
                                case ep_counts(E, Snap, Require, S) of
                                    true  -> record_result(Result, E, S);
                                    false -> S
                                end
                        end, State0, Charged),
    release_probe(Probe, maps:get(token, Info, 0)),
    State.

%% The fence of one endpoint: it exists, it is in the state the caller needs (any
%% but open; closed for a notification worker; half_open for the probe), and its
%% generation is the one read before the call. record_result/3 has no business
%% with an open breaker, and a result from before the endpoint last moved says
%% nothing about it now.
ep_counts(E, Snap, Require, #state{eps = Eps}) ->
    case Eps of
        #{E := #ep{cb_state = St, cb_gen = Gen}} ->
            ep_state_ok(St, Require) andalso maps:get(E, Snap, undefined) =:= Gen;
        _ ->
            false
    end.

ep_state_ok(open, _)           -> false;
ep_state_ok(_, any)            -> true;
ep_state_ok(St, Required)      -> St =:= Required.

%% @doc A success: the consecutive failures of the endpoint are over. Nothing is
%% replayed (see record_result/3): if the server came back without its state, its
%% heartbeat verdicts list the sessions it does not know.
ep_success(E, #state{eps = Eps} = State) ->
    case Eps of
        #{E := #ep{cb_state = closed, cb_failures = 0}} ->
            %% Steady state - nothing recovered.
            State;
        #{E := #ep{cb_state = closed, cb_failures = F}} ->
            %% Closed but failures > 0: the upstream had failing RPCs and answers
            %% again, without enough consecutive failures to trip the breaker.
            logger:info("Upstream recovered (closed, ~b prior failures)~s", [F, ep_tag(E, State)]),
            update_ep(E, fun(Ep) -> Ep#ep{cb_failures = 0} end, State);
        #{E := #ep{cb_state = half_open}} ->
            %% Probe succeeded - close the circuit, reset backoff.
            logger:info("Circuit breaker: half_open -> closed (probe succeeded)~s",
                        [ep_tag(E, State)]),
            emit_circuit_state(E, <<"closed">>, State),
            Base = State#state.cb_base_timeout,
            update_ep(E, fun(Ep) -> Ep#ep{cb_state = closed, cb_failures = 0,
                                          cb_cur_timeout = Base}
                         end, State);
        _ ->
            %% Open (a result recorded after the endpoint opened has no say) or
            %% not an endpoint of this channel.
            State
    end.

ep_failure(E, #state{eps = Eps, cb_threshold = Threshold} = State) ->
    case Eps of
        #{E := #ep{cb_state = closed, cb_failures = F}} ->
            NewF = F + 1,
            emit_endpoint_failure(E, State),
            case NewF >= Threshold of
                true  -> ep_trip(E, NewF, State);
                false -> update_ep(E, fun(Ep) -> Ep#ep{cb_failures = NewF} end, State)
            end;
        #{E := #ep{cb_state = half_open}} ->
            %% Probe failed - reopen with doubled timeout
            logger:warning("Circuit breaker: half_open -> open (probe failed, increasing "
                           "backoff)~s", [ep_tag(E, State)]),
            emit_endpoint_failure(E, State),
            ep_trip(E, keep, State);
        _ ->
            State
    end.

ep_trip(E, Failures, #state{eps = Eps, cb_max_timeout = MaxTimeout} = State) ->
    #{E := #ep{cb_cur_timeout = CurTimeout, cb_timer = Timer}} = Eps,
    %% Cancel any existing timer
    cancel_timer(Timer),

    %% Exponential backoff: double the timeout, capped at max
    NewTimeout = min(CurTimeout * 2, MaxTimeout),
    TRef = erlang:send_after(CurTimeout, self(), {circuit_half_open, E}),

    logger:warning("Circuit breaker: OPEN (will probe in ~bms)~s", [CurTimeout, ep_tag(E, State)]),
    emit_circuit_state(E, <<"open">>, State),

    update_ep(E, fun(Ep) ->
                         Ep#ep{cb_state = open,
                               cb_failures = case Failures of
                                                 keep -> Ep#ep.cb_failures;
                                                 N    -> N
                                             end,
                               cb_cur_timeout = NewTimeout,
                               cb_timer = TRef}
                 end, State).

%% Change endpoint E's breaker, publish it, and fold the endpoints into the
%% aggregate (sync_aggregate/2). Every assignment of an endpoint's state goes
%% through here, so the endpoint cell and the aggregate cell never lag the record.
update_ep(E, Fun, #state{eps = Eps, cb_state = OldAgg} = State) ->
    Old = maps:get(E, Eps),
    New = Fun(Old),
    publish_ep(E, New),
    %% A probe token only means something while the endpoint is half_open.
    _ = New#ep.cb_state =/= half_open andalso clear_probe(E),
    _ = New#ep.cb_state =/= Old#ep.cb_state andalso emit_endpoint_state(New),
    sync_aggregate(OldAgg, State#state{eps = Eps#{E := New}}).

%% The aggregate of the endpoint breakers: closed while any endpoint is closed,
%% else half_open while any is half_open, else open. It reads the breakers only
%% (a connection the channel has lost is not an event this process sees), so with
%% one endpoint it is exactly that endpoint's state. The aggregate generation
%% moves whenever the aggregate ENTERS half_open, from any state: a result read in
%% the state before cannot then be taken for one of the new half_open. The other
%% aggregate fields mirror endpoint 1 (they are the breaker itself with one
%% endpoint, and diagnostics beyond that).
sync_aggregate(OldAgg, #state{eps = Eps, cb_gen = Gen} = State) ->
    NewAgg = aggregate_state(Eps),
    NewGen = case NewAgg =/= OldAgg andalso NewAgg =:= half_open of
                 true  -> Gen + 1;
                 false -> Gen
             end,
    _ = NewAgg =/= OldAgg andalso publish_breaker(NewAgg, NewGen),
    #ep{cb_failures = Failures, cb_cur_timeout = CurTimeout, cb_timer = Timer} = maps:get(1, Eps),
    State#state{cb_state = NewAgg, cb_gen = NewGen, cb_failures = Failures,
                cb_cur_timeout = CurTimeout, cb_timer = Timer}.

aggregate_state(Eps) ->
    States = [St || #ep{cb_state = St} <- maps:values(Eps)],
    case {lists:member(closed, States), lists:member(half_open, States)} of
        {true, _}      -> closed;
        {false, true}  -> half_open;
        {false, false} -> open
    end.

initial_eps(Labels, BaseTimeout) ->
    maps:from_list([{I, #ep{label = L, cb_cur_timeout = BaseTimeout}}
                    || {I, L} <- lists:zip(lists:seq(1, length(Labels)), Labels)]).

publish_all_endpoints(#state{eps = Eps}) ->
    maps:foreach(fun(E, Ep) -> publish_ep(E, Ep), emit_endpoint_state(Ep) end, Eps),
    ok.

%% The generations of every endpoint, as they are now: the fence of a worker this
%% process starts.
snap_of(#state{eps = Eps}) ->
    maps:map(fun(_E, #ep{cb_gen = Gen}) -> Gen end, Eps).

%% " [endpoint host:port]" when there is more than one endpoint, so a log line
%% says which breaker moved; nothing with one (the lines are then as ever).
ep_tag(E, #state{eps = Eps}) when map_size(Eps) > 1 ->
    #{E := #ep{label = Label}} = Eps,
    unicode:characters_to_binary(io_lib:format(" [endpoint ~ts]", [Label]));
ep_tag(_E, _State) ->
    "".

%% The transition counter, labelled by endpoint.
emit_circuit_state(E, StateBin, #state{eps = Eps}) ->
    #{E := #ep{label = Label}} = Eps,
    telemetry:execute([yuzu, gw, upstream, circuit_state],
                      #{count => 1},
                      #{state => StateBin, endpoint => Label}).

%% A failure charged to an endpoint's breaker.
emit_endpoint_failure(E, #state{eps = Eps}) ->
    #{E := #ep{label = Label}} = Eps,
    telemetry:execute([yuzu, gw, upstream, endpoint_failure],
                      #{count => 1}, #{endpoint => Label}).

%% The state gauge of one endpoint (0 closed, 1 open, 2 half_open).
emit_endpoint_state(#ep{label = Label, cb_state = St}) ->
    telemetry:execute([yuzu, gw, upstream, endpoint_state],
                      #{state => case St of
                                     closed    -> ?CB_CLOSED;
                                     open      -> ?CB_OPEN;
                                     half_open -> ?CB_HALF_OPEN
                                 end},
                      #{endpoint => Label}),
    true.

cancel_timer(undefined) -> ok;
cancel_timer(TRef) -> erlang:cancel_timer(TRef).

%%%===================================================================
%%% Pending stream-status notifications (#4632)
%%%===================================================================

%% @doc The peer address of a notification, made safe by yuzu_gw_peer_addr. A
%% change is logged at debug level with the agent id and the original size only,
%% never the value itself.
-spec sanitize_peer_addr(binary(), term()) -> binary().
sanitize_peer_addr(AgentId, PeerAddr0) ->
    %% The result is always the sanitiser's copy, also when the value is equal to
    %% the input: the input may be a sub-binary that pins a large parent.
    PeerAddr = yuzu_gw_peer_addr:sanitize(PeerAddr0),
    case PeerAddr =:= PeerAddr0 of
        true ->
            ok;
        false ->
            logger:debug("Stream status notification for ~s: peer address replaced "
                         "(original size ~b bytes)",
                         [yuzu_gw_env:log_text(AgentId), peer_addr_size(PeerAddr0)])
    end,
    PeerAddr.

peer_addr_size(Addr) when is_binary(Addr) -> byte_size(Addr);
peer_addr_size(_Addr) -> 0.

%% @doc Send held notifications, first in first out, subject to the breaker.
%% Closed: drain up to the notify budget, the pending store first, then the
%% resends of refused notices into the slots left (at most
%% ?MAX_UNACKED_INFLIGHT of them). Open: nothing is sent, every entry stays
%% held. Half_open: only the single generation-aware probe is sent (the head
%% held entry, or a due resend when nothing is held, one at a time) and every
%% other entry stays held until the probe resolves. Called at the end of every
%% handler that can free a slot, close the breaker or add an entry, so there is
%% one send path and a new arrival never overtakes a held one.
-spec drain(#state{}) -> #state{}.
drain(#state{mode = flushed} = State) ->
    State;
drain(#state{mode = flushing, cb_state = CbState} = State) when CbState =/= closed ->
    %% The last gasp sends whatever the AGGREGATE breaker says: it is the only chance (which
    %% endpoints a notice may use is last_gasp_plan/1's decision).
    %% The breaker is not consulted or moved (count_flushed/2).
    Drained = drain(State#state{cb_state = closed}),
    Drained#state{cb_state = CbState};
drain(#state{cb_state = closed} = State) ->
    probe_idle_half_open(drain_unacked(drain_fresh(State)));
drain(#state{cb_state = half_open, notify_probe = undefined, notify_pids = Pids} = State)
        when map_size(Pids) < ?MAX_NOTIFY_INFLIGHT ->
    %% The probe goes to ONE half_open endpoint whose probe token is free (with one
    %% endpoint, that endpoint: no token, as ever). None free: the probe is out
    %% already, and nothing is sent until it is decided.
    case probe_ticket(State) of
        none     -> State;
        {ok, PE, Token} -> drain_probe(PE, Token, State)
    end;
drain(State) ->
    State.

drain_probe(PE, Token, #state{notify_pending = Pending} = State) ->
    case yuzu_gw_notify_queue:take(Pending) of
        empty ->
            %% Nothing held: a due resend is the probe, so a breaker that
            %% half-opened with only refused notices waiting is still decided.
            case take_ready_unacked(State) of
                {none, State1}        -> idle_probe(PE, Token, State1);
                {Key, Event, State1} -> start_probe(Key, Event, true, PE, Token, State1)
            end;
        {Key, Event, Pending1} ->
            start_probe(Key, Event, false, PE, Token,
                        mark_unacked_taken(Key, State#state{notify_pending = Pending1}))
    end.

%% The aggregate breaker is closed while any endpoint is, so the half_open clause of
%% drain/1 never runs for a half_open endpoint beside a closed one, and every other caller
%% avoids it: with several endpoints, give that endpoint its idle probe here (one at a
%% time, by its token). Never during a planned stop.
probe_idle_half_open(#state{mode = running, eps = Eps} = State) when map_size(Eps) > 1 ->
    Candidates = [E || {E, #ep{cb_state = half_open}} <- lists:sort(maps:to_list(Eps))],
    case Candidates =/= [] andalso first_token(Candidates, rpc_timeout() + ?PROBE_TOKEN_SLACK_MS) of
        {ok, PE, Token} -> idle_probe(PE, Token, State);
        _               -> State
    end;
probe_idle_half_open(State) ->
    State.

%% Nothing is held to probe with. With several endpoints a half_open endpoint is avoided by
%% every other caller, so on a quiet fleet nothing would ever decide it and a recovered
%% replica would stay unused: the probe is an empty BatchHeartbeat (the server answers it and
%% changes nothing), sent to that endpoint alone on its own worker, which reports its result
%% to the breaker like any call. One probe at a time (it holds the endpoint's token until it
%% answers or the token's hold passes); a failed probe reopens the endpoint, and its next
%% half_open cycle sends another. With one endpoint there is no token and every call passes
%% while half_open, so nothing is sent.
idle_probe(PE, Token, #state{eps = Eps, mode = running} = State) when map_size(Eps) > 1 ->
    case application:get_env(yuzu_gw, upstream_idle_probe, true) of
        false -> release_probe(token_of(PE, State), Token), State;
        _     -> start_idle_probe(PE, Token, State)
    end;
idle_probe(PE, Token, State) ->
    release_probe(token_of(PE, State), Token),
    State.

start_idle_probe(PE, Token, #state{eps = Eps} = State) ->
    Snap = snap_of(State),
    Plan = #{avoid => [E || E <- maps:keys(Eps), E =/= PE], targets => [PE], snap => Snap,
             probe => PE, token => Token},
    Gen = State#state.cb_gen,
    Timeout = rpc_timeout(),
    spawn(fun() ->
        {R0, Info} = do_rpc('BatchHeartbeat', #{heartbeats => [], gateway_node => <<>>},
                            batch_heartbeat, #{}, Timeout,
                            #{plan => Plan, failover => none}),
        %% Whatever the server answered, it ANSWERED: a status that blames the request (the
        %% breaker neither counts it a failure nor a success) is read as a success here, or a
        %% half_open endpoint that answers every probe that way would be probed again at once,
        %% for ever. A call that never reached a server (a local refusal, an encode fault) is
        %% no answer and is not reported at all: the token expires and the tick probes again.
        case R0 of
            {ok, _} ->
                gen_server:cast(?SERVER, {rpc_result, Gen, R0, Info});
            {local_error, _} ->
                ok;   %% no answer and no verdict: the token expires and the tick re-probes
            {error, too_many_streams} ->
                ok;   %% a local refusal is no verdict on the server either
            _ ->
                R = case is_breaker_failure(R0) of
                        true  -> R0;
                        false -> {ok, #{}}
                    end,
                gen_server:cast(?SERVER, {rpc_result, Gen, R, Info})
        end
    end),
    %% Nothing else runs drain on a quiet fleet: if the worker never reports (it was killed),
    %% this wakes the process once the probe's token has expired, and the endpoint is probed again.
    %% The token is held for the longer of the two probe deadlines (the notification probe's
    %% when it was taken in drain/1's half_open clause), so the tick waits for that.
    Hold = max(Timeout, State#state.notify_probe_timeout_ms),
    _ = erlang:send_after(Hold + ?PROBE_TOKEN_SLACK_MS + ?IDLE_PROBE_PAUSE_MS, self(), idle_probe_tick),
    State.

%% The endpoint a half_open probe is sent to, with its probe token taken: the
%% first half_open endpoint whose token is free. With one endpoint there is no
%% token (every call passes while half_open, as ever).
probe_ticket(#state{eps = Eps, notify_probe_timeout_ms = Timeout}) when map_size(Eps) =:= 1 ->
    _ = Timeout,
    {ok, 1, 0};
probe_ticket(#state{eps = Eps, notify_probe_timeout_ms = Timeout}) ->
    Candidates = [E || {E, #ep{cb_state = half_open}} <- lists:sort(maps:to_list(Eps))],
    first_token(Candidates, Timeout + ?PROBE_TOKEN_SLACK_MS).

first_token([], _Hold) -> none;
first_token([E | Rest], Hold) ->
    case take_probe_token(E, Hold) of
        {true, Value} -> {ok, E, Value};
        false         -> first_token(Rest, Hold)
    end.

%% The token to give back for a probe endpoint that took none (one endpoint).
token_of(PE, #state{eps = Eps}) when map_size(Eps) > 1 -> PE;
token_of(_PE, _State) -> undefined.

%% The closed drain of the pending store, up to the notify budget.
drain_fresh(#state{notify_pids = Pids, notify_pending = Pending} = State) ->
    case map_size(Pids) < notify_limit_now(State) of
        false ->
            State;
        true ->
            %% Per-key order: the head waits while an earlier event for the same
            %% key is still in flight, so a CONNECTED and the DISCONNECTED after
            %% it can never reach the server the other way round.
            case yuzu_gw_notify_queue:peek_key(Pending) of
                {empty, Pending0} ->
                    State#state{notify_pending = Pending0};
                {ok, HeadKey, Pending0} ->
                    case key_in_flight(HeadKey, Pids) of
                        true ->
                            State#state{notify_pending = Pending0};
                        false ->
                            {Key, Ev, Pending1} = yuzu_gw_notify_queue:take(Pending0),
                            State1 = mark_unacked_taken(Key, State#state{notify_pending = Pending1}),
                            {_Pid, State2} = spawn_notify(Key, Ev, State1),
                            drain_fresh(State2)
                    end
            end
    end.

%% NOTIFY-ACK: the due resends, into the slots the pending store left, at most
%% ?MAX_UNACKED_INFLIGHT in flight. Not during a planned stop's last gasp
%% (flush_unacked/1 has dealt with the retry set by then).
drain_unacked(#state{mode = flushing} = State) ->
    State;
drain_unacked(#state{notify_pids = Pids, notify_unacked_pids = UPids} = State) ->
    case map_size(Pids) < notify_limit_now(State) andalso
         map_size(UPids) < ?MAX_UNACKED_INFLIGHT of
        false ->
            State;
        true ->
            case take_ready_unacked(State) of
                {none, State1} ->
                    State1;
                {Key, Ev, State1} ->
                    {Pid, State2} = spawn_notify(Key, Ev, State1),
                    drain_unacked(State2#state{notify_unacked_pids = UPids#{Pid => Key}})
            end
    end.

%% How a stream-status notice is sent: during the last gasp (Flushing) by the last-gasp plan, any
%% other time by the usual call plan, which never probes and avoids endpoints that are not closed.
%% A function of its own so a test can pin the call site, not only the plan it uses.
-spec notify_call_mode(boolean(), #{pos_integer() => non_neg_integer()}) -> map().
notify_call_mode(true, Snap) ->
    #{plan => last_gasp_plan(Snap), failover => none};
notify_call_mode(false, Snap) ->
    #{probe => false, failover => none, snap => Snap}.

%% The plan of a notice sent during the last gasp: avoid what avoid_set/0 avoids, so a notice
%% is not sent to a hung server while a healthy one can carry it, and nothing when no closed
%% endpoint has a connection (a call planned the usual way would answer circuit_open and the
%% notice would be counted lost unsent).
-spec last_gasp_plan(#{pos_integer() => non_neg_integer()}) -> map().
last_gasp_plan(Snap) ->
    Avoid = avoid_set(),
    All = lists:sort(maps:keys(Snap)),
    #{avoid => Avoid, targets => All -- Avoid, snap => Snap, probe => undefined}.

%% One notification send on its own monitored worker. The result goes to this
%% process before the worker exits, so it is in the mailbox ahead of the 'DOWN'
%% that frees the slot.
spawn_notify(Key, {AgentId, Notification} = Ev, #state{notify_pids = Pids, cb_gen = Gen,
                                                        mode = SendMode} = State) ->
    Flushing = SendMode =:= flushing,
    Server = self(),
    Timeout = notify_rpc_timeout(State),
    Snap = snap_of(State),
    {Pid, _MonRef} = spawn_monitor(fun() ->
        %% Never retried (ordered pairs, fenced by stream_home_id; the gateway holds,
        %% acknowledges and resends its own), never a probe; it avoids endpoints that
        %% are not closed.
        %% The last gasp (mode `flushing') is the only chance to send what is held, and a
        %% planned call with no endpoint closed would answer circuit_open and count the notice
        %% lost without sending it. So it avoids exactly what avoid_set/0 does: the endpoints
        %% that are not closed while a closed endpoint with a connection exists (a notice
        %% is not sent to a hung server while a healthy one can carry it), and NOTHING when
        %% there is none.
        Mode = notify_call_mode(Flushing, Snap),
        {R, Info} = do_rpc('NotifyStreamStatus', Notification, notify_stream, #{}, Timeout, Mode),
        Result = ack_result(R),
        log_notify_result(AgentId, Result),
        Server ! {notify_result, self(), Result, Info}
    end),
    {Pid, State#state{notify_pids = Pids#{Pid => {Key, class_of(Notification), Ev, Gen}}}}.

%% The half_open probe: the head held entry (or a due resend), sent on a
%% monitored worker like any other, but it reports its result to this process
%% (send before exit, so the result reaches the mailbox before the 'DOWN'). The
%% message carries the result only, never the event. It goes to endpoint PE, the
%% one whose probe token the caller took.
start_probe(Key, {AgentId, Notification} = Event, IsResend, PE, Token,
            #state{notify_pids = Pids, notify_unacked_pids = UPids, cb_gen = Gen,
                   notify_probe_timeout_ms = ProbeTimeout, eps = Eps} = State) ->
    Server = self(),
    Snap = snap_of(State),
    Plan = #{avoid => [E || E <- maps:keys(Eps), E =/= PE], targets => [PE], snap => Snap,
             probe => case map_size(Eps) of 1 -> undefined; _ -> PE end, token => Token},
    {Pid, MonRef} = spawn_monitor(fun() ->
        {R, Info} = do_rpc('NotifyStreamStatus', Notification, notify_stream, #{},
                           ?DEFAULT_RPC_TIMEOUT_MS, #{plan => Plan, failover => none}),
        Result = ack_result(R),
        case Result of
            {local_error, _} ->
                %% Logged once, by resolve_probe/4, when it evicts the event.
                ok;
            _ ->
                log_notify_result(AgentId, Result)
        end,
        Server ! {notify_probe_result, self(), Gen, Result, Info}
    end),
    %% The gateway's own deadline for the probe (the client's bounds are
    %% library defaults an endpoint setting can remove): resolved or
    %% cancelled with the probe, see handle_info({notify_probe_timeout, ...}).
    Timer = erlang:send_after(ProbeTimeout, Server, {notify_probe_timeout, Pid, Gen}),
    UPids1 = case IsResend of
                 true  -> UPids#{Pid => Key};
                 false -> UPids
             end,
    State#state{notify_pids = Pids#{Pid => {Key, class_of(Notification), Event, Gen}},
                notify_unacked_pids = UPids1,
                notify_probe = #{pid => Pid, mref => MonRef, timer => Timer,
                                 gen => Gen, key => Key, event => Event,
                                 ep => PE, snap => Snap, token => Token}}.

%% What a probe that ended without a result is charged with: the endpoint it was
%% sent to, under the generations it was fenced with.
probe_info(#{ep := E, snap := Snap} = Probe) ->
    #{ep => E, targets => [E], snap => Snap, probe => E, avoid => [],
      token => maps:get(token, Probe, 0)};
probe_info(_Probe) ->
    undefined.

%% The warning a failed notification worker logs (a refusal is logged by this
%% process, rate limited, see settle_unacked/5).
log_notify_result(_AgentId, unacknowledged) ->
    ok;
log_notify_result(AgentId, Result) ->
    case public_result(Result) of
        {ok, _} -> ok;
        {error, Reason} ->
            logger:warning("Failed to notify stream status for ~s: ~p",
                           [yuzu_gw_env:log_text(AgentId), Reason])
    end.

%% @doc Retire the probe attempt: clear the record and free its slot, decide the
%% event, then (separately) decide the breaker. Called once per probe, by the
%% first of its result, its 'DOWN' and its deadline (which kills the worker).
%%
%% The event: ok retires it; an error gives it back at the head of the store
%% (the reserved slot guarantees it fits; a newer event for the same key wins and
%% the old one is dropped and counted); an acknowledged=false answer sends it to
%% the retry set (NOTIFY-ACK), like any refused send.
%%
%% A local encode exception ({local_error, _}) evicts the event instead and
%% leaves the breaker untouched (the first clause).
%%
%% The breaker: moved only when it is still half_open AND Gen is the generation
%% now current. In any other state the result is stale (a call path RPC closed or
%% reopened the breaker meanwhile, or it went half_open again): the breaker is
%% not touched, and on_success/on_failure have no clause for an open breaker. A
%% refusal does not move it either (record_result/2): the breaker stays
%% half_open, and the next held entry (or due resend) is probed at once.
-spec resolve_probe(non_neg_integer(), notify_result(), rpc_info() | undefined, #state{}) ->
          #state{}.
resolve_probe(_Gen, {local_error, {Class, Why}}, Info,
              #state{notify_probe = #{pid := Pid, mref := MonRef, timer := Timer,
                                      key := Key, event := {AgentId, Notification}},
                     notify_pids = Pids} = State) ->
    %% The head held entry could not be encoded here, and the same payload fails
    %% the same way on every probe: requeueing it would reopen the breaker for
    %% ever. Evict it, once, and leave the breaker alone (it is not a fact about
    %% the upstream); the caller's drain/1 then probes the next head at once. The
    %% failure is already counted by rpc_errors_total{code="encode"}.
    retire_probe(MonRef, Timer),
    emit_notify_lost(class_of(Notification), rejected, 1),
    logger:warning("Evicted held stream status notification for ~s: it cannot be "
                   "encoded (~p:~p); the circuit breaker is not affected",
                   [yuzu_gw_env:log_text(AgentId), Class, Why]),
    release_probe_of(Info),
    retire_probe_event(Pid, Key, lost, State#state{notify_probe = undefined,
                                                    notify_pids = maps:remove(Pid, Pids)});
resolve_probe(_Gen, {error, {Status, _Message}}, Info,
              #state{notify_probe = #{pid := Pid, mref := MonRef, timer := Timer,
                                      key := Key, event := {_AgentId, Notification}},
                     notify_pids = Pids} = State) when ?IS_REQUEST_FAULT(Status) ->
    %% The server answered that this notification itself was wrong. Requeueing it
    %% would be answered the same way by every probe, for ever (the breaker is
    %% not touched by such an answer, so nothing would slow the loop), so it is
    %% retired like an answered event. The worker already logged the failure; the
    %% breaker is left as it is, as for a local encode exception.
    retire_probe(MonRef, Timer),
    emit_notify_lost(class_of(Notification), rejected, 1),
    release_probe_of(Info),
    retire_probe_event(Pid, Key, lost, State#state{notify_probe = undefined,
                                                    notify_pids = maps:remove(Pid, Pids)});
resolve_probe(Gen, Result, Info,
              #state{notify_probe = #{pid := Pid, mref := MonRef, timer := Timer,
                                      key := Key, event := Event},
                     notify_pids = Pids} = State) ->
    retire_probe(MonRef, Timer),
    State0 = forget_unacked_pid(Pid, State#state{notify_probe = undefined,
                                                 notify_pids = maps:remove(Pid, Pids)}),
    {Retry, State1} = take_unacked_attempt(Key, State0),
    Class = class_of(element(2, Event)),
    State2 =
        case Result of
            {ok, _} ->
                retry_ended(Retry, acknowledged),
                State1;
            unacknowledged ->
                settle_unacked(Retry, Key, Class, Event, State1);
            {error, _} ->
                #state{notify_pending = Pending} = State1,
                case yuzu_gw_notify_queue:push_front(Key, Event, Class, Pending) of
                    {inserted, Q} ->
                        hold_unacked(Retry, Key, State1#state{notify_pending = Q});
                    {superseded, Q} ->
                        telemetry:execute([yuzu, gw, upstream, notify_coalesced],
                                          #{count => 1}, #{}),
                        State1#state{notify_pending = Q}
                end
        end,
    case Info of
        undefined ->
            #state{cb_state = CbState, cb_gen = CbGen} = State2,
            case CbState =:= half_open andalso Gen =:= CbGen of
                true  -> record_result(Result, State2);
                false -> State2
            end;
        _ ->
            %% Only an endpoint that is still half_open under the generation the
            %% probe was fenced with: a result after a call-path RPC closed or
            %% reopened it, or after it went half_open again, is stale.
            charge_info(Result, Info, half_open, State2)
    end.

release_probe_of(Info) -> release_info(Info).

%% A retired probe's event: its resend slot and retry-set entry go too.
retire_probe_event(Pid, Key, Outcome, State) ->
    {Retry, State1} = take_unacked_attempt(Key, forget_unacked_pid(Pid, State)),
    retry_ended(Retry, Outcome),
    State1.

%% @doc The probe is over: drop its monitor (and any 'DOWN' already delivered)
%% and its deadline timer. A timeout message that was already delivered is
%% harmless: it names a probe that is no longer recorded.
-spec retire_probe(reference(), reference()) -> ok.
retire_probe(MonRef, Timer) ->
    erlang:demonitor(MonRef, [flush]),
    _ = erlang:cancel_timer(Timer),
    ok.

%% @doc Decide a finished send's event (see the notify_result clause). A send
%% that was a resend of a refused notice (or one the retry set gave back to the
%% pending store) settles its retry-set entry too.
-spec settle_notify(yuzu_gw_notify_queue:key(), connected | disconnected,
                    yuzu_gw_notify_queue:event(), notify_result(), #state{}) -> #state{}.
settle_notify(Key, Class, Event, Result, State0) ->
    {Retry, State} = take_unacked_attempt(Key, State0),
    settle_notify(Retry, Key, Class, Event, Result, State).

settle_notify(Retry, _Key, _Class, _Event, {ok, _}, State) ->
    retry_ended(Retry, acknowledged),
    State;
settle_notify(Retry, Key, Class, Event, unacknowledged, State) ->
    settle_unacked(Retry, Key, Class, Event, State);
settle_notify(Retry, _Key, Class, _Event, {local_error, _}, State) ->
    emit_notify_lost(Class, rejected, 1),
    retry_ended(Retry, lost),
    State;
settle_notify(Retry, _Key, Class, _Event, {error, {Status, _Message}}, State)
  when ?IS_REQUEST_FAULT(Status) ->
    emit_notify_lost(Class, rejected, 1),
    retry_ended(Retry, lost),
    State;
settle_notify(Retry, _Key, Class, _Event, {error, _}, #state{mode = flushing} = State) ->
    %% The last gasp does not retry: a failure is a notice the server will not
    %% get from this gateway.
    emit_notify_lost(Class, shutdown, 1),
    retry_ended(Retry, lost),
    State;
settle_notify(Retry, Key, Class, Event, {error, _}, #state{notify_pending = Pending} = State) ->
    case yuzu_gw_notify_queue:push_front(Key, Event, Class, Pending) of
        {inserted, Pending1} ->
            telemetry:execute([yuzu, gw, upstream, notify_requeued], #{count => 1}, #{}),
            hold_unacked(Retry, Key, note_held(State#state{notify_pending = Pending1}));
        {superseded, Pending1} ->
            telemetry:execute([yuzu, gw, upstream, notify_coalesced], #{count => 1}, #{}),
            retry_ended(Retry, superseded),
            State#state{notify_pending = Pending1}
    end.

%%%===================================================================
%%% Notices the server did not acknowledge (NOTIFY-ACK, #5695)
%%%===================================================================

%% @doc A worker's result, with an OK answer of acknowledged=false told apart:
%% the server answered, but did not record the notice. Only an explicit `false'
%% counts (a decoded StreamStatusAck always carries the field; an OK without a
%% decoded map is not a refusal).
-spec ack_result(rpc_result()) -> notify_result().
ack_result({ok, #{acknowledged := false}}) -> unacknowledged;
ack_result(Result) -> Result.

%% @doc A fresh event for Key supersedes its retry-set entry: a waiting or due
%% resend is cancelled, one given back to the pending store is replaced there by
%% the caller's put, and one in flight is remembered as cancelled, so its result
%% is dropped (per-key order keeps the fresh event behind it).
-spec cancel_unacked(yuzu_gw_notify_queue:key(), #state{}) -> #state{}.
cancel_unacked(Key, #state{notify_unacked = U, notify_unacked_cancelled = C} = State) ->
    case maps:take(Key, U) of
        error ->
            State;
        {#{status := inflight} = Entry, U1} ->
            emit_unacked_ended(superseded),
            slow_out(Entry, State#state{notify_unacked = U1,
                                        notify_unacked_cancelled = C#{Key => true}});
        {#{status := Status} = Entry, U1} ->
            cancel_unacked_timer(Status),
            emit_unacked_ended(superseded),
            slow_out(Entry, State#state{notify_unacked = U1})
    end.

cancel_unacked_timer({waiting, TRef}) ->
    _ = erlang:cancel_timer(TRef),
    ok;
cancel_unacked_timer(_Status) ->
    ok.

%% @doc The pending store evicted Key's event: an entry that had given it back
%% to the store has nothing left to send.
-spec drop_held_unacked(yuzu_gw_notify_queue:key(), #state{}) -> #state{}.
drop_held_unacked(Key, #state{notify_unacked = U} = State) ->
    case maps:find(Key, U) of
        {ok, #{status := held} = Entry} ->
            emit_unacked_ended(lost),
            slow_out(Entry, State#state{notify_unacked = maps:remove(Key, U)});
        _ ->
            State
    end.

%% @doc Key's event was taken from the pending store to be sent: an entry that
%% had given it back there is in flight again.
-spec mark_unacked_taken(yuzu_gw_notify_queue:key(), #state{}) -> #state{}.
mark_unacked_taken(Key, #state{notify_unacked = U} = State) ->
    case maps:find(Key, U) of
        {ok, #{status := held} = Entry} ->
            State#state{notify_unacked = U#{Key := Entry#{status := inflight}}};
        _ ->
            State
    end.

%% @doc A send for Key resolved (a result, or its worker died): what the retry
%% set knew of it. `none': a first send; `cancelled': a resend a newer event
%% superseded; `{retry, Entry}': a resend, its entry removed (the caller puts
%% it back if it is still owed).
-spec take_unacked_attempt(yuzu_gw_notify_queue:key(), #state{}) ->
          {none | cancelled | {retry, unacked()}, #state{}}.
take_unacked_attempt(Key, #state{notify_unacked = U, notify_unacked_cancelled = C} = State) ->
    case maps:take(Key, C) of
        {true, C1} ->
            {cancelled, State#state{notify_unacked_cancelled = C1}};
        error ->
            case maps:find(Key, U) of
                {ok, #{status := inflight} = Entry} ->
                    {{retry, Entry},
                     slow_out(Entry, State#state{notify_unacked = maps:remove(Key, U)})};
                _ ->
                    {none, State}
            end
    end.

%% How a resend's entry ended, counted once per entry (a cancelled one was
%% counted when it was cancelled).
retry_ended({retry, _Entry}, Outcome) -> emit_unacked_ended(Outcome);
retry_ended(_NoneOrCancelled, _Outcome) -> ok.

%% A failed resend was given back to the pending store: its entry is kept (as
%% `held'), so the backoff goes on from where it was if it is refused again.
hold_unacked({retry, Entry}, Key, #state{notify_unacked = U} = State) ->
    slow_in(Entry, State#state{notify_unacked = U#{Key => Entry#{status := held}}});
hold_unacked(_NoneOrCancelled, _Key, State) ->
    State.

%% A notify worker is done: its resend slot is free.
forget_unacked_pid(Pid, #state{notify_unacked_pids = UPids} = State) ->
    State#state{notify_unacked_pids = maps:remove(Pid, UPids)}.

%% @doc The server answered acknowledged=false: the notice was not delivered.
%% Counted, then held for a resend after a backoff, unless
%%   - a newer event for the key superseded it (dropped);
%%   - a planned stop's last gasp is running (lost, `unacknowledged');
%%   - it is a DISCONNECTED first refused more than the window ago (lost);
%%   - the retry set is full (notify_pending_max entries; lost).
%% A CONNECTED has no window: it is resent while this node holds its session
%% (unacked_due/3). The breaker is not touched (record_result/2).
-spec settle_unacked(none | cancelled | {retry, unacked()}, yuzu_gw_notify_queue:key(),
                     connected | disconnected, yuzu_gw_notify_queue:event(), #state{}) ->
          #state{}.
settle_unacked(Retry, Key, Class, Event, State) ->
    telemetry:execute([yuzu, gw, upstream, notify_unacknowledged], #{count => 1},
                      #{event => Class}),
    settle_unacked1(Retry, Key, Class, Event, State).

settle_unacked1(cancelled, _Key, _Class, _Event, State) ->
    State;
settle_unacked1(Retry, _Key, Class, {AgentId, _}, #state{mode = flushing} = State) ->
    yuzu_gw_safe_call:warn_limited(notify_unacknowledged,
                                   "Server did not record the ~s stream status notice for ~s "
                                   "(acknowledged=false) during the planned-stop flush; not "
                                   "sent again", [Class, yuzu_gw_env:log_text(AgentId)]),
    emit_notify_lost(Class, unacknowledged, 1),
    retry_ended(Retry, lost),
    State;
settle_unacked1(Retry, Key, Class, {AgentId, _} = Event,
                #state{notify_pending = Pending, notify_unacked = U,
                       notify_pending_max = Cap, unacked_base_ms = Base, unacked_max_ms = Max,
                       unacked_disc_window_ms = Window, unacked_slow_after_ms = SlowAfter,
                       unacked_slow_max_ms = SlowMax} = State) ->
    Now = erlang:monotonic_time(millisecond),
    {First, Prev, Refusals} = case Retry of
                                  {retry, #{first := F, delay := D} = E} ->
                                      {F, D, maps:get(refusals, E, 1) + 1};
                                  none ->
                                      {Now, undefined, 1}
                              end,
    Over = Class =:= disconnected andalso Now - First >= Window,
    Full = Retry =:= none andalso map_size(U) >= Cap,
    case yuzu_gw_notify_queue:is_held(Key, Pending) of
        true ->
            %% A newer event for the key is held already (it would have cancelled
            %% this entry; kept for safety): it wins.
            retry_ended(Retry, superseded),
            State;
        false when Over; Full ->
            yuzu_gw_safe_call:warn_limited(notify_unacknowledged,
                                           "Server did not record the ~s stream status notice for "
                                           "~s (acknowledged=false); giving up after ~b ms (~s)",
                                           [Class, yuzu_gw_env:log_text(AgentId), Now - First,
                                            case Over of
                                                true -> "the disconnected window passed";
                                                false -> "the retry set is full"
                                            end]),
            emit_notify_lost(Class, unacknowledged, 1),
            retry_ended(Retry, lost),
            State;
        false ->
            %% Slow or not is decided here, once, and stored in the entry:
            %% slow_in/2 and slow_out/2 read the flag, not the clock.
            Slow = slow_now(Class, First, Now, SlowAfter),
            Delay = case Slow of
                        true  -> slow_unacked_delay(SlowMax);
                        false -> next_unacked_delay(Prev, Base, Max)
                    end,
            TRef = erlang:start_timer(Delay, self(), {notify_unacked_due, Key}),
            yuzu_gw_safe_call:warn_limited(notify_unacknowledged,
                                           "Server did not record the ~s stream status notice for "
                                           "~s (acknowledged=false; refused ~b time(s) over ~b ms); "
                                           "sending it again in ~b ms",
                                           [Class, yuzu_gw_env:log_text(AgentId), Refusals,
                                            Now - First, Delay]),
            Entry = #{event => Event, class => Class, first => First, refusals => Refusals,
                      slow => Slow, delay => Delay, status => {waiting, TRef}},
            slow_in(Entry, State#state{notify_unacked = U#{Key => Entry}})
    end.

%% @doc The slow phase's delay (#6059 stopgap): uniform in 0.8 x SlowMax ..
%% SlowMax. A fixed interval jittered by up to 20% (down, so SlowMax stays the
%% longest delay) rather than decorrelated jitter: that one's floor stays the
%% base, so a third of its draws at the cap fall below it, anywhere down to the
%% base. The band holds every slowed key to at most one resend per 0.8 x
%% SlowMax, and still spreads keys that were slowed together over a fifth of
%% the interval.
-spec slow_unacked_delay(pos_integer()) -> pos_integer().
slow_unacked_delay(SlowMax) ->
    Lo = max(1, SlowMax - SlowMax div 5),
    Lo + rand:uniform(SlowMax - Lo + 1) - 1.

%% @doc Whether a refusal settled at Now puts its entry in the slow phase: a
%% CONNECTED whose first refusal (First) was SlowAfterMs or more ago, with no
%% acknowledgement since (that removes the entry). A DISCONNECTED never is (its window bounds it).
-spec slow_now(connected | disconnected, integer(), integer(), non_neg_integer()) ->
          boolean().
slow_now(connected, First, Now, SlowAfterMs) ->
    Now - First >= SlowAfterMs;
slow_now(disconnected, _First, _Now, _SlowAfterMs) ->
    false.

%% @doc Whether an entry is in the slow phase: its stored flag (an entry
%% without one, of an older state not upgraded by code_change/3, is not).
-spec is_slow(map()) -> boolean().
is_slow(#{slow := true}) -> true;
is_slow(_Entry) -> false.

%% The count of entries in the slow phase follows every entry put into the
%% retry set (slow_in/2) and every entry taken out of it (slow_out/2); an entry
%% whose status changes in place keeps its count. Both read the entry's stored
%% flag, so an entry leaves the count exactly as it entered it.
slow_in(Entry, #state{notify_unacked_slow = N} = State) ->
    case is_slow(Entry) of
        true  -> State#state{notify_unacked_slow = N + 1};
        false -> State
    end.

slow_out(Entry, #state{notify_unacked_slow = N} = State) ->
    case is_slow(Entry) of
        true  -> State#state{notify_unacked_slow = max(0, N - 1)};
        false -> State
    end.

%% @doc The next backoff delay: decorrelated jitter, min(Max, uniform(Base,
%% 3 x Prev)), from Base for the first refusal.
-spec next_unacked_delay(undefined | pos_integer(), pos_integer(), pos_integer()) ->
          pos_integer().
next_unacked_delay(undefined, Base, Max) ->
    next_unacked_delay(Base, Base, Max);
next_unacked_delay(Prev, Base, Max) ->
    Hi = max(Base, 3 * Prev),
    min(Max, Base + rand:uniform(Hi - Base + 1) - 1).

%% @doc A backoff ended. A CONNECTED is resent only while this node still holds
%% its session (a session that ended or was replaced has nothing to announce;
%% its DISCONNECTED normally cancelled the entry already). A registry that is
%% not running does not stop it: that is not evidence the session is gone.
%%
%% While a crashed agent owner is restarted (OWNER-RESTART) its registry row is
%% briefly absent: the predecessor's DOWN removed it and the successor has not
%% recovered it yet. A CONNECTED that becomes due then ends as session_gone.
%% That is harmless: the successor sends the session's DISCONNECTED, and on
%% recovery a fresh CONNECTED of its own (yuzu_gw_agent:try_recover/2), so the
%% dropped resend would have been superseded anyway; if recovery fails the
%% session has ended and there is nothing to announce.
-spec unacked_due(yuzu_gw_notify_queue:key(), unacked(), #state{}) -> #state{}.
unacked_due({AgentId, SessionId, _Home} = Key, #{class := Class} = Entry,
            #state{notify_unacked = U, notify_unacked_ready = Q} = State) ->
    Held = Class =:= disconnected orelse
           case yuzu_gw_registry:lookup_local_session(AgentId) of
               {ok, {_Pid, S}} -> ensure_binary(S) =:= SessionId;
               error -> false;
               {error, unavailable} -> true
           end,
    case Held of
        true ->
            Q1 = queue:in(Key, Q),
            Q2 = case queue:len(Q1) > 2 * map_size(U) + 64 of
                     true  -> queue:filter(fun(K) -> is_ready_unacked(K, U) end, Q1);
                     false -> Q1
                 end,
            State#state{notify_unacked = U#{Key := Entry#{status := ready}},
                        notify_unacked_ready = Q2};
        false ->
            emit_unacked_ended(session_gone),
            slow_out(Entry, State#state{notify_unacked = maps:remove(Key, U)})
    end.

is_ready_unacked(Key, U) ->
    case maps:find(Key, U) of
        {ok, #{status := ready}} -> true;
        _ -> false
    end.

%% @doc The next due resend, marked in flight, or `none'. Keys that are no
%% longer due (cancelled or re-armed since they were queued) are skipped. A key
%% with a send in flight cannot be due (its entry would be `inflight'); one is
%% left queued, for safety.
-spec take_ready_unacked(#state{}) ->
          {none, #state{}} | {yuzu_gw_notify_queue:key(), yuzu_gw_notify_queue:event(), #state{}}.
take_ready_unacked(#state{notify_unacked = U, notify_unacked_ready = Q,
                          notify_pids = Pids} = State) ->
    case queue:out(Q) of
        {empty, _} ->
            {none, State};
        {{value, Key}, Q1} ->
            case maps:find(Key, U) of
                {ok, #{status := ready, event := Event} = Entry} ->
                    case key_in_flight(Key, Pids) of
                        false ->
                            {Key, Event,
                             State#state{notify_unacked = U#{Key := Entry#{status := inflight}},
                                         notify_unacked_ready = Q1}};
                        true ->
                            {none, State}
                    end;
                _ ->
                    take_ready_unacked(State#state{notify_unacked_ready = Q1})
            end
    end.

%% @doc A planned stop's last gasp begins. A refused CONNECTED that waits for a
%% resend is dropped (the session ends with the stop; counted lost, shutdown).
%% A refused DISCONNECTED that waits is put at the head of the pending store and
%% sent with the rest (a stale CONNECTED left at the server is the worse
%% outcome). Entries in flight or given back to the store stay: their results
%% settle them, and nothing is resent from here on.
-spec flush_unacked(#state{}) -> #state{}.
flush_unacked(#state{notify_unacked = U} = State) ->
    State1 = maps:fold(fun flush_unacked_entry/3, State, U),
    State1#state{notify_unacked_ready = queue:new()}.

flush_unacked_entry(_Key, #{status := Status}, State) when Status =:= inflight;
                                                           Status =:= held ->
    State;
flush_unacked_entry(Key, #{status := Status, class := connected} = Entry,
                    #state{notify_unacked = U} = State) ->
    cancel_unacked_timer(Status),
    emit_notify_lost(connected, shutdown, 1),
    emit_unacked_ended(lost),
    slow_out(Entry, State#state{notify_unacked = maps:remove(Key, U)});
flush_unacked_entry(Key, #{status := Status, class := disconnected, event := Event} = Entry,
                    #state{notify_unacked = U, notify_pending = Pending} = State) ->
    cancel_unacked_timer(Status),
    case yuzu_gw_notify_queue:push_front(Key, Event, disconnected, Pending) of
        {inserted, Pending1} ->
            note_held(State#state{notify_unacked = U#{Key := Entry#{status := held}},
                                  notify_pending = Pending1});
        {superseded, Pending1} ->
            emit_unacked_ended(superseded),
            slow_out(Entry, State#state{notify_unacked = maps:remove(Key, U),
                                        notify_pending = Pending1})
    end.

%% @doc The retry set is dropped with the process or the end of a flush. What
%% only it holds (entries waiting or due) is counted lost (shutdown) here, by
%% class; entries in flight or given back to the store are counted with those.
-spec drop_unacked(#state{}) -> non_neg_integer().
drop_unacked(#state{notify_unacked = U}) ->
    maps:fold(fun(_Key, #{status := Status, class := Class}, N) ->
                      emit_unacked_ended(lost),
                      case Status of
                          S when S =:= inflight; S =:= held ->
                              N;
                          _ ->
                              cancel_unacked_timer(Status),
                              emit_notify_lost(Class, shutdown, 1),
                              N + 1
                      end
              end, 0, U).

emit_unacked_keys(N, Slow) ->
    telemetry:execute([yuzu, gw, upstream, notify_unacked], #{keys => N, slow_keys => Slow},
                      #{}).

emit_unacked_ended(Outcome) ->
    telemetry:execute([yuzu, gw, upstream, notify_unacked_ended], #{count => 1},
                      #{outcome => Outcome}).

%% The slots held back for Key's admission: one per send in flight whose event
%% may come back (not yet resolved), except one for Key itself.
reserved_slots(Key, #state{notify_pids = Pids}) ->
    maps:fold(fun(_Pid, {K, _, _, _}, N) when K =/= Key -> N + 1;
                 (_Pid, _Other, N) -> N
              end, 0, Pids).

key_in_flight(Key, Pids) ->
    lists:any(fun({K, _, _, _}) -> K =:= Key; (_) -> false end, maps:values(Pids)).

class_of(#{event := 'CONNECTED'}) -> connected;
class_of(_Notification)           -> disconnected.

%% The notify sends drain/1 may have in flight now.
notify_limit_now(#state{mode = flushing}) -> ?STOP_NOTIFY_INFLIGHT;
notify_limit_now(_State)                   -> ?MAX_NOTIFY_INFLIGHT.

%% A send during the last gasp gets what is left of the flush, at most the usual.
notify_rpc_timeout(#state{mode = flushing, flush_deadline = Deadline}) ->
    max(1, min(?DEFAULT_RPC_TIMEOUT_MS, Deadline - erlang:monotonic_time(millisecond)));
notify_rpc_timeout(_State) ->
    ?DEFAULT_RPC_TIMEOUT_MS.

%% A result of a last-gasp send: counted, the breaker untouched.
count_flushed({ok, _}, #state{flush_sent = N} = State) -> State#state{flush_sent = N + 1};
count_flushed(_Result, State) -> State.

%% The last gasp is over when nothing is held and nothing is in flight.
maybe_end_flush(#state{mode = flushing, notify_pending = Pending, notify_pids = Pids} = State) ->
    case yuzu_gw_notify_queue:size(Pending) =:= 0 andalso
         not lists:any(fun(V) -> V =/= resolved end, maps:values(Pids)) of
        true  -> end_flush(State);
        false -> State
    end;
maybe_end_flush(State) ->
    State.

%% End the last gasp: count what is left (held, and sends still in flight) as
%% lost, reply to the caller, and refuse everything from now on.
end_flush(#state{flush_from = From, flush_timer = Timer, flush_sent = Sent,
                 notify_pending = Pending, notify_pids = Pids} = State) ->
    _ = erlang:cancel_timer(Timer),
    Held = held_by_class(Pending),
    InFlight = [C || {_K, C, _E, _G} <- maps:values(Pids)],
    Left = lists:sum([N || {_, N} <- Held]) + length(InFlight) + drop_unacked(State),
    [emit_notify_lost(C, shutdown, N) || {C, N} <- Held],
    [emit_notify_lost(C, shutdown, 1) || C <- InFlight],
    case Left of
        0 -> logger:info("Planned stop: ~b stream-status notification(s) sent, none left", [Sent]);
        _ -> logger:warning("Planned stop: ~b stream-status notification(s) sent, ~b not sent "
                            "by the flush deadline (counted in "
                            "yuzu_gw_upstream_notify_lost_total{reason=\"shutdown\"})",
                            [Sent, Left])
    end,
    gen_server:reply(From, #{sent => Sent, left => Left}),
    %% Counted now, so neither their late results nor terminate/2 count them again.
    Resolved = maps:map(fun(_Pid, _V) -> resolved end, Pids),
    State#state{mode = flushed, flush_from = undefined, flush_timer = undefined,
                notify_pids = Resolved,
                notify_pending = yuzu_gw_notify_queue:new(yuzu_gw_notify_queue:cap(Pending)),
                notify_unacked = #{}, notify_unacked_ready = queue:new(),
                notify_unacked_pids = #{}, notify_unacked_cancelled = #{},
                notify_unacked_slow = 0}.

%% Held events by class, read once at the end of a flush or in terminate/2.
held_by_class(Pending) ->
    Classes = [class_of(N) || {_Key, {_Agent, N}} <- yuzu_gw_notify_queue:to_list(Pending)],
    [{C, length([x || C1 <- Classes, C1 =:= C])} || C <- [connected, disconnected]].

%% Track the high-water mark after the store grew.
note_held(#state{notify_pending = Pending, notify_hwm_cur = Cur} = State) ->
    case yuzu_gw_notify_queue:size(Pending) of
        N when N > Cur ->
            State1 = State#state{notify_hwm_cur = N},
            emit_notify_held(State1),
            State1;
        _ ->
            State
    end.

emit_notify_held(#state{notify_hwm_cur = Cur, notify_hwm_prev = Prev,
                        notify_pending_max = Max}) ->
    telemetry:execute([yuzu, gw, upstream, notify_held],
                      #{hwm => max(Cur, Prev), max => Max}, #{}).

emit_notify_lost(_Class, _Reason, 0) ->
    ok;
emit_notify_lost(Class, Reason, N) ->
    telemetry:execute([yuzu, gw, upstream, notify_lost], #{count => N},
                      #{event => Class, reason => Reason}).

%% The held-notification cap when notify_pending_max is not set (#5695): three
%% keys per agent connection the agent listeners admit (the sum of their
%% limits.max_connections), and at least 15,000. Why three: the store holds one
%% key per agent session and stream home touched while notices cannot be sent.
%% A server that is down lets no agent get a new session (ProxyRegister fails),
%% so an outage holds at most one DISCONNECTED per agent; a server that is up
%% but slow lets an agent that flaps register again, which holds its old
%% session's DISCONNECTED and its new session's CONNECTED: two per agent for
%% one flap of the whole fleet. Three leaves a third of the fleet room for a
%% second flap. 15,000 is three times the 5,000-agent target of a gateway, for a
%% listener with no connection ceiling. At the shipped ceiling of 60,000 that is
%% 180,000 keys (about 1 KB each held, see docs/user-manual/gateway.md), which
%% is a ceiling, not an allocation.
-spec default_notify_pending_max() -> pos_integer().
default_notify_pending_max() ->
    Listeners = case application:get_env(yuzu_gw, grpc_listeners, []) of
                    L when is_list(L) -> L;
                    _ -> []
                end,
    Conns = lists:sum([N || E <- Listeners, is_map(E), yuzu_grpc_listener:routes_agent(E),
                            N <- [maps:get(max_connections, maps:get(limits, E, #{}), infinity)],
                            is_integer(N), N > 0]),
    min(?MAX_NOTIFY_PENDING_MAX, max(?MIN_DEFAULT_NOTIFY_PENDING_MAX, 3 * Conns)).

%% @doc The two numbers the notify_queue gauges report: held keys and workers.
-spec notify_counts(#state{}) -> {non_neg_integer(), non_neg_integer()}.
notify_counts(#state{notify_pending = Pending, notify_pids = Pids}) ->
    {yuzu_gw_notify_queue:size(Pending), map_size(Pids)}.

%% @doc Report the gauges once per handler, and only when the handler changed
%% either number. Before is notify_counts/1 taken at the top of the handler.
-spec report_notify_counts({non_neg_integer(), non_neg_integer()}, #state{}) -> #state{}.
report_notify_counts(Before, #state{notify_pids = Pids, guardian_pids = GPids,
                                    notify_unacked = U, notify_unacked_slow = Slow,
                                    notify_unacked_reported = Reported,
                                    notify_unacked_slow_reported = SlowReported} = State) ->
    %% The lane figures the pressure sampler reads (lane_snapshot/0) follow the
    %% worker sets, which only the handlers that end here change.
    cell_put(?CELL_NOTIFY, map_size(Pids)),
    cell_put(?CELL_GUARDIAN, map_size(GPids)),
    case notify_counts(State) of
        Before                  -> ok;
        {Pending, Inflight}     -> emit_notify_queue(Pending, Inflight)
    end,
    %% NOTIFY-ACK: the keys awaiting a resend and those of them in the slow
    %% phase, reported when either changed.
    case map_size(U) of
        Reported when Slow =:= SlowReported ->
            State;
        Keys ->
            emit_unacked_keys(Keys, Slow),
            State#state{notify_unacked_reported = Keys, notify_unacked_slow_reported = Slow}
    end.

emit_notify_queue(Pending, Inflight) ->
    telemetry:execute([yuzu, gw, upstream, notify_queue],
                      #{pending => Pending, inflight => Inflight}, #{}).

%%%===================================================================
%%% Registration replay: the pump
%%%===================================================================

%% End of every handler that can change what the replay may do: drain the held
%% notifications, then pump the replay. The caller reports the notify gauges
%% (report_notify_counts/2 with the counts taken at the top of its handler).
settle(State) ->
    release_settled(maybe_end_flush(pump_replay(drain_guardian(drain(State))))).

%%%===================================================================
%%% Guardian forwards: the hold (see the module doc)
%%%===================================================================

%% Whether a held forward may be sent now: the aggregate breaker is closed (the send
%% goes to a closed endpoint and feeds that endpoint's breaker), or half_open (one send
%% at a time, see guardian_window/1: with ONE endpoint every call passes, as a forward
%% passed before the hold, and the send decides nothing; with several, no endpoint is
%% closed, so the send is the probe of one half_open endpoint, see guardian_ticket/1).
%% Never while open.
-spec guardian_gate(#state{}) -> boolean().
guardian_gate(#state{mode = flushed}) -> false;
guardian_gate(#state{cb_state = closed}) -> true;
guardian_gate(#state{cb_state = half_open}) -> true;
guardian_gate(_State) -> false.

%% The most Guardian sends in flight now: the live drain window, and ONE while the
%% breaker is half_open (a send beside the probe could make the probe time out, which
%% reopens the breaker with a longer backoff).
-spec guardian_window(#state{}) -> pos_integer().
guardian_window(#state{cb_state = half_open}) -> 1;
guardian_window(#state{gwin = Win}) -> Win.

%% The probe a send is, when the breaker is half_open with several endpoints: the token
%% of the first half_open endpoint whose token is free, held past the worker's own
%% deadline (so the token cannot lapse under a live send). `none' when no token is free
%% (the probe is out already: nothing is sent). A send that is no probe takes no token.
-spec guardian_ticket(#state{}) -> none | {ok, guardian_ticket()}.
guardian_ticket(#state{cb_state = half_open, eps = Eps}) when map_size(Eps) > 1 ->
    Candidates = [E || {E, #ep{cb_state = half_open}} <- lists:sort(maps:to_list(Eps))],
    Hold = rpc_timeout() + ?GUARDIAN_DEADLINE_MARGIN_MS + ?PROBE_TOKEN_SLACK_MS,
    case first_token(Candidates, Hold) of
        {ok, PE, Token} -> {ok, {PE, Token}};
        none            -> none
    end;
guardian_ticket(_State) ->
    {ok, none}.

guardian_release(none)              -> ok;
guardian_release({Endpoint, Token}) -> release_probe(Endpoint, Token).

%% Start workers for the entries that are ready while the drain window has room.
%% Called by settle/1, so after every result, every breaker move and every tick.
drain_guardian(State) ->
    case guardian_gate(State) of
        true  -> guardian_drain_loop(erlang:monotonic_time(millisecond), State);
        false -> State
    end.

guardian_drain_loop(Now, State) ->
    guardian_drain_loop(Now, undefined, State).

%% Budget: undefined until the first expired entry, then the monotonic microsecond at
%% which this call stops clearing expired entries and sends itself a continue message
%% (a backlog of expired entries must not hold this process for its whole length).
%% Spawns need no budget: the window bounds them. A probe's token is taken before the
%% index is touched and given back when nothing is sent with it.
guardian_drain_loop(Now, Budget, #state{guardian_pids = GPids} = State) ->
    case map_size(GPids) >= guardian_window(State) of
        true ->
            State;
        false ->
            case guardian_ticket(State) of
                none           -> State;
                {ok, Ticket}   -> guardian_drain_pop(Now, Budget, Ticket, State)
            end
    end.

guardian_drain_pop(Now, Budget, Ticket, #state{gq = Q} = State) ->
    case yuzu_gw_guardian_queue:next(Now, Q) of
        empty ->
            guardian_release(Ticket),
            State;
        {wait, Due} ->
            guardian_release(Ticket),
            guardian_arm_timer(Due, Now, State);
        {ok, AgentId, Seq, Tried, Q1} ->
            State1 = State#state{gq = Q1},
            case yuzu_gw_guardian_store:take(Seq) of
                gone ->
                    %% Already ended (a late wake-up of a delivered or expired entry).
                    guardian_release(Ticket),
                    guardian_drain_next(Now, Budget, guardian_leave(AgentId, Seq, retired, State1));
                {ok, #{frame := Frame, admitted_ms := Admitted, attempts := Attempts}} ->
                    case yuzu_gw_guardian_store:expired(Admitted, Now) of
                        true ->
                            guardian_release(Ticket),
                            guardian_drain_next(Now, Budget,
                                                guardian_lost(AgentId, Seq, ttl, State1));
                        false ->
                            guardian_drain_loop(Now, Budget,
                                                spawn_guardian(AgentId, Seq, Attempts, Frame,
                                                               Ticket, Tried, State1))
                    end
            end
    end.

%% After an entry was cleared without a send: go on, or stop for now when the budget
%% is spent. Stopping leaves the rest in the index (nothing is popped), and one
%% continue message (never two) brings the drain back, behind whatever else is queued.
guardian_drain_next(Now, Budget0, State) ->
    Clock = erlang:monotonic_time(microsecond),
    Budget = case Budget0 of
                 undefined -> Clock + ?GUARDIAN_SLICE_US;
                 _         -> Budget0
             end,
    case Clock >= Budget of
        false ->
            guardian_drain_loop(Now, Budget, State);
        true ->
            case State of
                #state{gdrain_cont = true} ->
                    State;
                _ ->
                    self() ! guardian_drain_continue,
                    State#state{gdrain_cont = true}
            end
    end.

%% One backoff timer, for the earliest due time seen; a later one is covered by the
%% drain that the earlier one causes.
guardian_arm_timer(Due, Now, #state{gtimer = Timer} = State) ->
    case Timer of
        {Armed, _} when Armed =< Due ->
            State;
        _ ->
            case Timer of
                {_, Old} -> _ = erlang:cancel_timer(Old), ok;
                undefined -> ok
            end,
            Ref = erlang:start_timer(max(1, Due - Now), self(), guardian_due),
            State#state{gtimer = {Due, Ref}}
    end.

%% Settle a worker's entry with Result and mark the worker answered (its exit, which
%% frees its slot, follows). The result is first charged to the breaker of the endpoint
%% it went to (Info names it; `undefined' for a worker killed at its deadline, whose
%% endpoint nobody knows), so a dead endpoint opens its own breaker and later sends
%% avoid it.
guardian_answered(Pid, {ok, {AgentId, Seq, Attempts, false, TRef, Ticket, Tried}}, Result, Info,
                  State) ->
    Before = notify_counts(State),
    guardian_release(Ticket),
    State0 = guardian_charge(Result, Info, Ticket, Tried, State),
    State1 = guardian_outcome(AgentId, Seq, Attempts, Result, Info, State0),
    Marked = (State1#state.guardian_pids)#{Pid := {AgentId, Seq, Attempts, true, TRef, Ticket,
                                                    Tried}},
    report_notify_counts(Before, settle(State1#state{guardian_pids = Marked})).

%% Charge a send's result to its endpoint's breaker (charge_info/4): the same
%% machinery every other call uses, never a second breaker. A send that is no probe
%% counts only while its endpoint is closed and in the generation the send started
%% under; a probe, only while its endpoint is half_open under that generation (its
%% success closes the endpoint, its failure reopens it, a timeout included whether or
%% not the entry was sent before). What is charged is narrower than for a
%% notification, on purpose (guardian_breaker_result/2).
guardian_charge(_Result, undefined, _Ticket, _Tried, State) ->
    State;
guardian_charge(Result, Info, Ticket, Tried, State) ->
    %% A probe's result must decide its endpoint, so a probe's timeout is charged
    %% whatever the entry's send count (the first-send-only rule is for a send into a
    %% closed breaker): else a blackholed endpoint probed with an entry that was sent
    %% before would keep its token for ever, stay half_open and starve the healthy
    %% endpoint beside it of its probe.
    {Require, Sent} = case Ticket of
                          none -> {closed, Tried};
                          _    -> {half_open, 0}
                      end,
    charge_info(guardian_breaker_result(Result, Sent), Info, Require, State).

%% What a Guardian result says about the ENDPOINT. A frame is whatever an agent sent, so
%% what one frame can provoke must not open the breaker every other call shares:
%%   charged        a success; no connection, a lost connection or a client exception;
%%                  a timeout, on the entry's first send only (a probe's timeout is
%%                  always charged: the probe must decide its endpoint)
%%   not charged    an answered gRPC status of any kind (the endpoint answered, whatever
%%                  it thinks of this frame: a notification charges these, a Guardian
%%                  forward does not), acknowledged=false, a stream-limit refusal, a
%%                  local fault, and a timeout of an entry that was sent and failed
%%                  before (a frame that times out every time on a healthy endpoint
%%                  could otherwise open its breaker on a node with nothing else
%%                  succeeding; a dead endpoint times out many entries once each, and
%%                  opens)
%% A result that is not charged is given as `unacknowledged', which record_result/3
%% leaves the breaker untouched for (no failure, no recovery) while the probe token the
%% call held is still given back.
guardian_breaker_result({ok, #{acknowledged := false}}, _Tried) ->
    unacknowledged;
guardian_breaker_result({error, too_many_streams}, _Tried) ->
    {local_error, too_many_streams};
guardian_breaker_result({error, {?GRPC_STATUS_BIN_DEADLINE_EXCEEDED, _}} = Result, Tried) ->
    first_send_only(Result, Tried);
guardian_breaker_result({error, {internal, _}} = Result, Tried) ->
    %% The shape classify_rpc/4 gives a transport failure or an exception of the client.
    case classify_guardian_result(Result) of
        {retry, timeout, _} -> first_send_only(Result, Tried);
        _                   -> Result
    end;
guardian_breaker_result({error, {connection_lost, _}} = Result, _Tried) ->
    Result;
guardian_breaker_result({error, {Status, _Message}}, _Tried) when is_binary(Status) ->
    unacknowledged;
guardian_breaker_result(Result, _Tried) ->
    Result.

first_send_only(Result, 0)      -> Result;
first_send_only(_Result, _Tried) -> unacknowledged.

%% One send on its own monitored worker, planned like every upstream call
%% (do_rpc/6): it goes to an endpoint whose breaker is closed and never fails over (a
%% retry is the hold's job), so a dead endpoint's sends time out until its breaker
%% opens and none after. A probe (Ticket) goes to its half_open endpoint alone. The
%% worker reports its result and what it knows of its endpoints to this process (sent
%% before it exits, so ahead of its DOWN); the message never carries the frame.
spawn_guardian(AgentId, Seq, Attempts, Frame, Ticket, Tried,
               #state{guardian_pids = GPids, eps = Eps} = State) ->
    Server = self(),
    Timeout = rpc_timeout(),
    Snap = snap_of(State),
    Mode = case Ticket of
               none ->
                   #{probe => false, failover => none, snap => Snap};
               {PE, Token} ->
                   #{plan => #{avoid => [E || E <- maps:keys(Eps), E =/= PE], targets => [PE],
                               snap => Snap, probe => PE, token => Token},
                     failover => none}
           end,
    %% Linked, so the worker dies with this process (a kill included, which no
    %% terminate/2 sees): none outlives it to send again beside the recovery. Exits
    %% are trapped, so its own death arrives as an 'EXIT' message. The gateway also
    %% bounds it: the deadline timer kills a worker that overruns the RPC timeout.
    Pid = spawn_link(fun() ->
        Request = #{agent_id => AgentId, response => Frame},
        {Result, Info} = do_rpc('ForwardGuardianMessage', Request, guardian,
                                #{}, Timeout, Mode),
        Server ! {guardian_result, self(), Result, Info}
    end),
    TRef = erlang:start_timer(Timeout + ?GUARDIAN_DEADLINE_MARGIN_MS, Server,
                              {guardian_deadline, Pid}),
    State#state{guardian_pids = GPids#{Pid => {AgentId, Seq, Attempts, false, TRef, Ticket,
                                               Tried}}}.

%% How a Guardian forward's result decides its entry (the module doc's table):
%%   delivered              the server took it
%%   {retire, rejected}     it will never be accepted: the server says INVALID_ARGUMENT (the
%%                          one status that is its statement that the report can never be
%%                          stored), or it cannot be encoded
%%   {retry, Reason, Kind}  held again; Reason labels yuzu_gw_guardian_forward_retried_total,
%%                          Kind says whether the try counts toward the attempt limit:
%%                          `counted' (the server answered an error that is not
%%                          INVALID_ARGUMENT, said acknowledged=false, or did not answer in
%%                          time: a frame it never takes) or `uncounted' (a transport failure or
%%                          a local refusal, which says nothing about the entry)
-spec classify_guardian_result(rpc_result()) ->
          delivered | {retire, rejected} |
          {retry, unacknowledged | transport | timeout | status | stream_limit,
           counted | uncounted}.
classify_guardian_result({ok, #{acknowledged := false}}) ->
    {retry, unacknowledged, counted};
classify_guardian_result({ok, _}) ->
    delivered;
classify_guardian_result({local_error, _}) ->
    {retire, rejected};
classify_guardian_result({error, too_many_streams}) ->
    {retry, stream_limit, uncounted};
classify_guardian_result({error, {connection_lost, _}}) ->
    {retry, transport, uncounted};
classify_guardian_result({error, {?GRPC_STATUS_BIN_INVALID_ARGUMENT, _Message}}) ->
    %% The one terminal (design doc 7.4, rule 2): the server's own statement that this report can
    %% never be stored. The other four request-fault statuses (NOT_FOUND, ALREADY_EXISTS,
    %% FAILED_PRECONDITION, OUT_OF_RANGE) fall to the counted retry below: the contract never
    %% answers them on this call, so one that arrives is a server mistake, which must return the
    %% report and not lose it.
    {retire, rejected};
classify_guardian_result({error, {?GRPC_STATUS_BIN_DEADLINE_EXCEEDED, _}}) ->
    {retry, timeout, counted};
classify_guardian_result({error, {?GRPC_STATUS_BIN_UNAVAILABLE, _}}) ->
    {retry, transport, uncounted};
classify_guardian_result({error, {?GRPC_STATUS_BIN_RESOURCE_EXHAUSTED, _}}) ->
    {retry, stream_limit, uncounted};
classify_guardian_result({error, {internal, Message}}) when is_binary(Message) ->
    %% The shape classify_rpc/4 gives a transport failure or an exception of the
    %% client: nothing answered.
    case binary:match(Message, <<"timeout">>) of
        nomatch -> {retry, transport, uncounted};
        _       -> {retry, timeout, counted}
    end;
classify_guardian_result({error, {Status, _Message}}) when is_binary(Status) ->
    {retry, status, counted};
classify_guardian_result(_Other) ->
    %% circuit_open, or a shape this clause list does not know: nothing proves the
    %% server looked at the entry.
    {retry, transport, uncounted}.

%% A worker's result, applied to the index, the table and the counters.
guardian_outcome(AgentId, Seq, Attempts, Result, Info,
                 #state{gwin = Win, gwin_max = WinMax} = State) ->
    Now = erlang:monotonic_time(millisecond),
    case classify_guardian_result(Result) of
        delivered ->
            telemetry:execute([yuzu, gw, guardian, forward_delivered], #{count => 1}, #{}),
            %% The ref is read from the entry before guardian_leave/4 deletes it.
            State1 = guardian_leave(AgentId, Seq, delivered,
                                    guardian_note_ack(AgentId, Seq, Result, State)),
            State1#state{glast_ok_ms = Now, gwin = min(WinMax, Win + 1),
                         gdeliv = note_delivery(AgentId, Now, State1#state.gdeliv)};
        {retire, rejected} ->
            %% The one terminal (design doc 7.4, rule 2): INVALID_ARGUMENT or a local encode
            %% error ends the report as lost{rejected}, counted, with the rate-limited WARN of
            %% log_guardian_failure/2. The gateway holds no memory of rejections and does not
            %% read a run of them as a server fault: mass rejection is not defended here, and the
            %% server answers INVALID_ARGUMENT on this call only once PR 3's gate is met (design
            %% doc 7.4).
            log_guardian_failure(AgentId, Result),
            guardian_lost(AgentId, Seq, rejected, State);
        {retry, Reason, Kind} ->
            log_guardian_failure(AgentId, Result),
            guardian_retry(AgentId, Seq, Attempts, Reason, Kind, Now,
                           guardian_endpoint_local(Reason, Info, State), State)
    end.

%% A delivered report whose agent marked it for acknowledgement (yuzu_gw_guardian_signal).
%% Only on the server's explicit `acknowledged = true': a `delivered' result with no such
%% field (a test double) says nothing about the report, so nothing is told the agent.
guardian_note_ack(AgentId, Seq, {ok, #{acknowledged := true}}, #state{gsig = Sig} = State) ->
    case yuzu_gw_guardian_store:frame(Seq) of
        {ok, Frame} ->
            case yuzu_gw_guardian_signal:ack_ref(Frame) of
                {ok, Ref} ->
                    State#state{gsig = yuzu_gw_guardian_signal:add_ack(AgentId, Ref, Sig)};
                none ->
                    State
            end;
        gone ->
            State
    end;
guardian_note_ack(_AgentId, _Seq, _Result, State) ->
    State.

%% Whether a failed send is the fault of ONE endpoint, not of the server as a whole:
%% a timeout that went to a known endpoint while another endpoint's breaker is closed
%% with no failure on it. That endpoint's own breaker owns it (guardian_charge/4 has
%% charged it, and it opens after the threshold, after which no send goes there); the
%% shared drain window is not cut for it, or one dead endpoint of several would pin the
%% window of the whole node near one while the healthy ones idle.
guardian_endpoint_local(timeout, #{ep := Ep}, #state{eps = Eps}) when is_integer(Ep),
                                                                    map_size(Eps) > 1 ->
    lists:any(fun({E, #ep{cb_state = closed, cb_failures = 0}}) -> E =/= Ep;
                 (_) -> false
              end, maps:to_list(Eps));
guardian_endpoint_local(_Reason, _Info, _State) ->
    false.

guardian_retry(AgentId, Seq, Attempts, Reason, Kind, Now, EndpointLocal,
               #state{gfails = Fails, gfirst = First, gdeliv = Deliv, gweak = Weak,
                      gwin = Win} = State) ->
    %% The window halves on an unacknowledged answer or a timeout, except a timeout
    %% that is one endpoint's (see guardian_endpoint_local/3).
    Win1 = case {Reason, EndpointLocal} of
               {unacknowledged, _} -> max(1, Win div 2);
               {timeout, false}    -> max(1, Win div 2);
               _                   -> Win
           end,
    %% The entry's first failed try of any kind is the anchor of the rule below.
    First1 = case First of
                 #{Seq := _} -> First;
                 _           -> First#{Seq => {AgentId, Now}}
             end,
    %% A counted try (an answered error, an unacknowledged answer, a timeout) counts
    %% toward the attempt limit only when it says the ENTRY is the problem, not the
    %% server: some upstream call succeeded lately (a heartbeat, a notify, a
    %% registration, a forward: glast_ok_ms, or a heartbeat flush, which stamps the hold
    %% table's health slot: guardian_last_ok/1; with nothing succeeding it is an outage)
    %% AND the failure is not shared: another agent's Guardian forward was delivered
    %% after this entry's first failed try, or no other agent has a failing head. A
    %% Guardian store that fails for every agent while heartbeats still succeed fails
    %% every head at once and delivers nothing, so it ends by the TTL, not as a mass
    %% of `attempts' losses. Anchored to the first failed try, never to "the last 30
    %% s": eight tries fit in well under 30 s after the store breaks.
    Prior = maps:get(Seq, Fails, 0),
    {Counted, Weak1} =
        case Kind =:= counted andalso guardian_healthy(guardian_last_ok(State), Now) of
            true ->
                case guardian_try_class(AgentId, Seq, First1, Deliv) of
                    none   -> {Prior, Weak};
                    %% The entry's first charged try is not classified: the anchor is its
                    %% own first failure, so no other delivery can be after it yet.
                    _Class when Prior =:= 0 -> {1, Weak};
                    strong -> {Prior + 1, Weak};
                    weak   -> {Prior + 1, Weak#{Seq => true}}
                end;
            false ->
                {Prior, Weak}
        end,
    case Kind =:= counted andalso Counted >= ?GUARDIAN_ANSWERED_LIMIT of
        true ->
            %% Poison only when every charged try after the first was strong (another
            %% agent's report got through after this entry's first failure: the fleet
            %% shows the report itself is the problem). A weak try (it was the only
            %% failing agent) leaves it unproven: the agent is owed, not given up on.
            Retired = case Weak1 of
                          #{Seq := true} -> attempts;
                          _              -> poison
                      end,
            guardian_lost(AgentId, Seq, Retired,
                          State#state{gwin = Win1, gfirst = First1, gweak = Weak1});
        false ->
            Fails1 = case Counted of 0 -> Fails; _ -> Fails#{Seq => Counted} end,
            guardian_requeue(AgentId, Seq, Attempts, Reason, Now,
                             State#state{gfails = Fails1, gfirst = First1, gwin = Win1,
                                         gweak = Weak1})
    end.

%% How a charged try's failure is its own (see guardian_retry/8). `First' already
%% holds Seq. strong: another agent's Guardian forward was delivered after the entry's
%% first failed try (tested first, so a try where both hold is strong). weak: no
%% delivery shows it, but no other agent has a failing head. none: neither, so the
%% failure is shared and the try is not charged.
guardian_try_class(AgentId, Seq, First, Deliv) ->
    {_, FirstMs} = maps:get(Seq, First),
    case delivered_by_other_after(AgentId, FirstMs, Deliv) of
        true  -> strong;
        false -> case map_size(First) =:= 1 of
                     true  -> weak;
                     false -> none
                 end
    end.

delivered_by_other_after(AgentId, Ms, [{Ms1, A1} | Rest]) ->
    case A1 =/= AgentId of
        true  -> Ms1 > Ms;
        false -> case Rest of
                     [{Ms2, _} | _] -> Ms2 > Ms;
                     []             -> false
                 end
    end;
delivered_by_other_after(_AgentId, _Ms, []) ->
    false.

%% Record a delivery by AgentId. The list keeps the newest delivery and the newest
%% by an agent other than that one, so the agents in it always differ.
note_delivery(AgentId, Now, [{_, AgentId} | Rest]) -> [{Now, AgentId} | Rest];
note_delivery(AgentId, Now, [Newest | _])          -> [{Now, AgentId}, Newest];
note_delivery(AgentId, Now, [])                    -> [{Now, AgentId}].

guardian_healthy(undefined, _Now) -> false;
guardian_healthy(Last, Now)       -> Now - Last =< ?GUARDIAN_HEALTHY_WINDOW_MS.

%% When an upstream call last succeeded: the later of this process's own reading (a registration,
%% a notify, an inventory call, a delivered forward: glast_ok_ms) and the heartbeat buffer's stamp
%% in the hold table, which cannot reach this process's state (#10803).
%% The attempt rule and the replay gate read it, so they share one reading of "healthy".
guardian_last_ok(#state{glast_ok_ms = Own}) ->
    case {Own, yuzu_gw_guardian_store:upstream_ok_ms()} of
        {undefined, Beat} -> Beat;
        {Own, undefined}  -> Own;
        {Own, Beat}       -> max(Own, Beat)
    end.

%% The entry goes back to the head of its agent's FIFO with a backoff, and its
%% table row is released (with its stored attempts, which count only the times its
%% sender died).
guardian_requeue(AgentId, Seq, StoredAttempts, Reason, Now, #state{gq = Q} = State) ->
    case yuzu_gw_guardian_queue:retry(AgentId, Now, Q) of
        {ok, _IndexAttempts, _Due, Q1} ->
            _ = yuzu_gw_guardian_store:release(Seq, StoredAttempts),
            telemetry:execute([yuzu, gw, guardian, forward_retried], #{count => 1},
                              #{reason => Reason}),
            State#state{gq = Q1};
        {error, not_in_flight} ->
            State
    end.

%% A worker that exited without a result: the send's fate is unknown. It is held
%% again once; the second time it is given up, because a frame that kills its sender
%% would kill every retry.
guardian_worker_died(AgentId, Seq, Attempts, State) ->
    Now = erlang:monotonic_time(millisecond),
    Died = Attempts + 1,
    case Died >= ?GUARDIAN_CRASH_LIMIT of
        true  -> guardian_lost(AgentId, Seq, crashed, State);
        false -> guardian_requeue(AgentId, Seq, Died, crashed, Now, State)
    end.

%% The entry in flight for AgentId leaves the index (Outcome: delivered | retired),
%% its row is deleted and its in-memory count forgotten.
guardian_leave(AgentId, Seq, Outcome, #state{gq = Q, gfails = Fails, gfirst = First,
                                             gweak = Weak} = State) ->
    Q1 = case yuzu_gw_guardian_queue:done(AgentId, Outcome, Q) of
             {ok, Done}                -> Done;
             {error, not_in_flight}    -> Q
         end,
    ok = yuzu_gw_guardian_store:delete(Seq),
    State#state{gq = Q1, gfails = maps:remove(Seq, Fails), gfirst = maps:remove(Seq, First),
                gweak = maps:remove(Seq, Weak)}.

%% The same, counted lost with Reason.
guardian_lost(AgentId, Seq, Reason, State) ->
    ok = yuzu_gw_guardian:give_up(AgentId, Reason, 1, entry_origin(Seq)),
    guardian_leave(AgentId, Seq, retired, State).

%% Where the entry Seq came from (its session and peer, stamped at admission), read before
%% the entry is deleted: the give-up that follows names them. An entry that is gone has no
%% origin, which marks nobody's session in particular.
entry_origin(Seq) ->
    case yuzu_gw_guardian_store:origin(Seq) of
        {ok, Origin} -> Origin#{from => upstream};
        gone         -> #{from => upstream}
    end.

%%%-------------------------------------------------------------------
%%% RETENTION REASONING (docs/clock-guarded-retention.md, parts 1 to 7)
%%%
%%% This pass deletes held Guardian forwards older than guardian_hold_ttl_ms. It is
%%% in-memory and per node (the hold table is an ETS table owned by the supervisor,
%%% nothing is persisted or shared), which decides each part:
%%%  1. The clock. Only erlang:monotonic_time: the admission stamp and every reading
%%%     compared with it come from the same monotonic clock, in one VM, so a wall
%%%     clock step (NTP, an operator, a VM resume) can neither expire the hold at once
%%%     nor hold it for ever. A suspended host pauses the clock, which only lengthens
%%%     the TTL: the safe direction. No stamp is compared across nodes or restarts.
%%%  2. A guard against a bad reading: not applicable. The monotonic clock has no
%%%     wall-clock jump to refuse, and the bound below is the same whatever the reading.
%%%  3. Persisted state of the guard (a high-water mark, a dedup record): not
%%%     applicable, nothing is persisted. A restart of this process keeps the table
%%%     and the stamps; a restart of the node loses both together.
%%%  4. Alarm on a refused pass: not applicable, because no pass is refused. What
%%%     expires is counted per entry (forward_returned, reason ttl; forward_lost, reason
%%%     no_custody, for an agent whose row says it keeps no copy: the give-up table in
%%%     yuzu_gw_guardian remaps it) and the age of the oldest held entry is a gauge, so a
%%%     sweep that falls behind is visible.
%%%  5. Batching. A pass runs in time slices (GUARDIAN_SLICE_US of work, at most
%%%     GUARDIAN_SLICE_MAX entries as a safety bound) and goes on in a self-sent
%%%     continue message until no expired entry remains, so a burst of expired
%%%     entries clears in one chain, not at a fixed rate that keeps them holding the
%%%     caps while fresh frames are refused. One chain is live at a time (gsweep).
%%%  6. A cap on what one pass may delete in total: not applicable, and deliberately
%%%     so. The pass deletes only what is expired by its own clock, which is the
%%%     whole point of the hold; a cap would keep expired frames holding the limits.
%%%  7. The TTL is absolute: an entry is expired when it has been held for the TTL
%%%     since admission, whatever its attempts, its agent or the breaker state (a
%%%     retry does not reset it; recovery keeps the stamp).
%%% The owed rows (yuzu_gw_guardian_store) follow the same disposition: only monotonic readings
%%% are compared, in this VM, nothing is persisted (a node restart empties the rows and their
%%% stamps together), and a pass is bounded by the number of agents (one row per agent), so no
%%% cap on a pass is needed. Three things act on a row, each recorded in
%%% docs/clock-guarded-retention.md:
%%%   - every 30 s from the tick, sweep_owed/1 deletes a `settled' row whose last round began 30
%%%     minutes ago (backoff memory; no other state is swept);
%%%   - every second, the signal tick (yuzu_gw_guardian_signal) deletes an `owed' or `no_custody'
%%%     row, acknowledged or not, whose agent has had no session on this node for 600 s (`owed') or 120 s (`no_custody'), unbroken
%%%     (the clock is the tick's own, the registry's answer `unavailable' is no evidence and clears
%%%     it); an `asked' row reaches this by its own timeout first, 60 to 180 s after its replay;
%%%   - the ask timeout (60 s with no reply and no admitted report of the agent, 180 s at most) and
%%%     the hold renewal (60 s) are retry clocks: they delete nothing and change a row only to
%%%     `owed', never because of silence from a live session.
%%% A row of a LIVE session is never deleted because of time or silence: it ends with a `done',
%%% the session's end, a re-registration, or the settled sweep.
%%% Single writer: not a concern; this process is the only deleter by sweep, and the
%%% table's delete/1 frees each bound exactly once.
%%%-------------------------------------------------------------------

%% Start a sweep unless its chain is already running (the tick calls this every
%% second; the chain's own continue message does the work in between).
guardian_sweep_start(#state{gsweep = true} = State) ->
    State;
guardian_sweep_start(State) ->
    guardian_sweep_step(State).

%% One slice of the sweep. When it stopped on its budget, with expired entries
%% possibly left, send ourselves the continue message that is the next slice and
%% record that the chain is live; when it finished, the chain ends.
guardian_sweep_step(State) ->
    Now = erlang:monotonic_time(millisecond),
    Deadline = erlang:monotonic_time(microsecond) + ?GUARDIAN_SLICE_US,
    case guardian_sweep(Now, Deadline, ?GUARDIAN_SLICE_MAX, State) of
        {done, State1} ->
            State1#state{gsweep = false};
        {more, State1} ->
            self() ! guardian_sweep_continue,
            State1#state{gsweep = true}
    end.

%% Expire entries that outlived the TTL, oldest first, until none is left (`done') or
%% the slice is spent (`more': Left entries or Deadline, whichever comes first). An
%% entry in flight is skipped, not a place to stop: its result (or its worker's
%% deadline) is still to come, and the entries behind it expire meanwhile. An entry
%% the index does not know yet (its wake-up has not been handled) is deleted and
%% counted all the same; the wake-up then finds it gone.
guardian_sweep(_Now, _Deadline, 0, State) ->
    {more, State};
guardian_sweep(Now, Deadline, Left, #state{gq = Q, gfails = Fails, gfirst = First,
                                           gweak = Weak} = State) ->
    case yuzu_gw_guardian_store:oldest_idle() of
        none ->
            {done, State};
        {Seq, AgentId, Admitted, _InFlight} ->
            case yuzu_gw_guardian_store:expired(Admitted, Now) of
                false ->
                    {done, State};
                true ->
                    Removed = case yuzu_gw_guardian_queue:remove(Seq, Q) of
                                  {ok, _, Q1}          -> {ok, Q1};
                                  {error, unknown}     -> {ok, Q};
                                  {error, in_flight}   -> in_flight
                              end,
                    case Removed of
                        in_flight ->
                            {done, State};
                        {ok, Q2} ->
                            Origin = entry_origin(Seq),
                            %% Given up BEFORE the row is deleted, as guardian_lost/4 does: a kill
                            %% between the two calls leaves the row, which the restart indexes and
                            %% expires again (one report counted twice, an over-count), never a row
                            %% that is gone with no count and no owed row (K3, COD-01).
                            ok = yuzu_gw_guardian:give_up(AgentId, ttl, 1, Origin),
                            ok = yuzu_gw_guardian_store:delete(Seq),
                            State1 = State#state{gq = Q2, gfails = maps:remove(Seq, Fails),
                                                 gfirst = maps:remove(Seq, First),
                                                 gweak = maps:remove(Seq, Weak)},
                            case erlang:monotonic_time(microsecond) >= Deadline of
                                true  -> {more, State1};
                                false -> guardian_sweep(Now, Deadline, Left - 1, State1)
                            end
                    end
            end
    end.

%% Repair the hold's counters if a process was killed in the middle of changing them (K4,
%% yuzu_gw_guardian_store:settle/0). It reads the reservation rows (a few at a time) and does
%% nothing else unless one names a dead process; a repair waits for live admits and deletes
%% for at most 100 ms and is only ever the tick's or a restart's. A fault in it costs this
%% repair, never this process.
guardian_settle_counters() ->
    try yuzu_gw_guardian_store:settle_marked() of
        deferred ->
            yuzu_gw_safe_call:warn_limited(guardian_counter_repair_deferred,
                                           "The Guardian hold's counters could not be repaired yet: "
                                           "a live admit or delete outlasted the wait", []),
            ok;
        {repaired, _HighWater} = Repaired ->
            Repaired;
        _ ->
            ok
    catch
        Class:Reason ->
            yuzu_gw_safe_call:warn_limited(guardian_counter_repair_failed,
                                           "The Guardian hold's counter repair failed: ~p:~p",
                                           [Class, Reason]),
            ok
    end.

%% After a repair of the hold's counters: index the held rows the queue does not know. A session
%% killed after its row was written and before its wake-up was cast (inside the admit's
%% reservation, yuzu_gw_guardian_store:admit_with/5) leaves such a row. Nothing would send it:
%% the drain reads the index. The TTL sweep reads the table, so the row would end at its TTL as
%% a give-up (never delivered), or at the restart that indexes every row. The queue's put is idempotent on the
%% sequence number, so a row already indexed, or one whose wake-up is still in the mailbox,
%% is not queued twice. An entry in flight is never one of these (it is in the queue), so it is
%% left alone. The scan copies no frame and runs only after a repair, which has just recounted
%% every row. These rows were counted accepted if the session got that far; if it did not, the
%% balance reads above `accepted' by one (see gateway.md).
%%
%% The scan stops at HighWater, the sequence number the repair read while it held the gate and had
%% drained every live admit (yuzu_gw_guardian_store:settle_marked/0): an entry at or below it has
%% finished its admit, so its accepted count came first; an entry above it is a live admission made
%% after the gate dropped, and its own wake-up indexes it, after its accepted count (COD-R3-03). A
%% scan without the bound could queue and deliver such an entry ahead of its own count.
guardian_reindex_unqueued(#state{gq = Q0, gsig = Sig0} = State, HighWater) ->
    Now = erlang:monotonic_time(millisecond),
    Entries = try yuzu_gw_guardian_store:scan_index(HighWater)
              catch error:badarg -> []
              end,
    {Q, Sig, Indexed} =
        lists:foldl(
          fun(#{in_flight := true}, Acc) ->
                  Acc;
             (#{seq := Seq, agent := AgentId, attempts := Attempts, admitted_ms := AdmittedMs},
              {QAcc, SAcc, N}) ->
                  case yuzu_gw_guardian_queue:put(AgentId, Seq, Attempts, Now, QAcc) of
                      {queued, QNext} ->
                          %% What a wake-up does for a frame it names: an agent whose replay is
                          %% out is still sending, so its timeout is given longer (from the
                          %% frame's own admission time, never moving a later stamp back).
                          {QNext, yuzu_gw_guardian_signal:note_frame(AgentId, Seq, AdmittedMs, SAcc),
                           N + 1};
                      {duplicate, _} ->
                          {QAcc, SAcc, N}
                  end
          end, {Q0, Sig0, 0}, Entries),
    case Indexed of
        0 -> ok;
        _ -> telemetry:execute([yuzu, gw, guardian, forward_recovered], #{count => Indexed}, #{}),
             logger:warning("Indexed ~b held guardian forward(s) the queue did not have, after a "
                            "repair of the hold's counters", [Indexed])
    end,
    State#state{gq = Q, gsig = Sig}.

%% init/1: index what a restarted instance finds in the table, in admission order
%% (so each agent's order is kept). An entry that was in flight may have been sent
%% by a worker nobody hears from any more: its attempts are raised by one and it is
%% sent again (the server stores a redelivery once); at the crash limit it is given
%% up as crashed, because a frame that kills this process on every attempt must end.
recover_guardian(#state{gq = Q0} = State) ->
    Now = erlang:monotonic_time(millisecond),
    %% A kill of this process or of a session in the middle of a change of the hold's counters
    %% leaves a reservation that names a dead process: repair it now, so the counters equal the
    %% rows before the first entry is indexed (K4; the tick repairs one that is left later).
    _ = guardian_settle_counters(),
    Entries = try yuzu_gw_guardian_store:scan_index()
              catch error:badarg -> []
              end,
    {Q, Recovered, Lost} =
        lists:foldl(
          fun(#{seq := Seq, agent := AgentId, attempts := Attempts0, in_flight := InFlight} = Entry,
              {QAcc, R, L}) ->
                  Attempts = case InFlight of true -> Attempts0 + 1; false -> Attempts0 end,
                  case InFlight andalso Attempts >= ?GUARDIAN_CRASH_LIMIT of
                      true ->
                          %% Given up BEFORE the row is deleted (see guardian_sweep/4): a kill
                          %% between the two leaves the entry in flight in the table, and the next
                          %% start reaches this clause again and gives it up once more.
                          ok = yuzu_gw_guardian:give_up(AgentId, crashed, 1,
                                                        #{session => maps:get(session, Entry),
                                                          peer => maps:get(peer, Entry),
                                                          from => upstream}),
                          ok = yuzu_gw_guardian_store:delete(Seq),
                          {QAcc, R, L + 1};
                      false ->
                          _ = yuzu_gw_guardian_store:release(Seq, Attempts),
                          {_, QNext} = yuzu_gw_guardian_queue:put(AgentId, Seq, Attempts, Now, QAcc),
                          {QNext, R + 1, L}
                  end
          end, {Q0, 0, 0}, Entries),
    case Recovered of
        0 -> ok;
        _ -> telemetry:execute([yuzu, gw, guardian, forward_recovered], #{count => Recovered}, #{})
    end,
    case Recovered + Lost of
        0 -> ok;
        _ -> logger:warning("Upstream client restarted with ~b held guardian forward(s): "
                            "~b indexed again, ~b given up as crashed", [Recovered + Lost, Recovered, Lost])
    end,
    State#state{gq = Q}.

%% Sweep the owed rows (settled rows nothing touched for 30 minutes go) at most once in
%% OWED_SWEEP_MS. See RETENTION REASONING above: the same clock and the same reasoning as
%% the TTL sweep, with the 30 minute bound in yuzu_gw_guardian_store.
guardian_owed_sweep(#state{gowed_swept_ms = Last} = State) ->
    Now = erlang:monotonic_time(millisecond),
    case Last =:= undefined orelse Now - Last >= ?OWED_SWEEP_MS of
        true ->
            _ = yuzu_gw_guardian_store:sweep_owed(Now),
            telemetry:execute([yuzu, gw, guardian, peerless], yuzu_gw_guardian_store:peerless_count(), #{}),
            State#state{gowed_swept_ms = Now};
        false ->
            State
    end.

%% The signal tick (#10803; yuzu_gw_guardian_signal): holds for the agents that are
%% owed and replays for the ones the gate lets go. The gate reading is here because the
%% breaker, the last success and the failing heads are this process's; the module decides
%% the rest. A fault in it is logged (at most once a second) and costs this tick's signals,
%% never this process: it also drives the notify path.
guardian_signal_tick(State0) ->
    %% The acks go first and their state is kept whatever the rest of the tick does.
    #state{gsig = Sig} = State = guardian_flush_acks(State0),
    Now = erlang:monotonic_time(millisecond),
    try
        {Gate, Why} = guardian_signal_gate(State, Now),
        telemetry:execute([yuzu, gw, guardian, replay_gate], #{}, #{reason => Why}),
        yuzu_gw_guardian_signal:tick(Now, Gate, Sig)
    of
        Sig1 -> State#state{gsig = Sig1}
    catch
        Class:Reason ->
            yuzu_gw_safe_call:warn_limited(guardian_signal_tick_failed,
                                           "The guardian signal tick failed: ~p:~p", [Class, Reason]),
            State
    end.

guardian_flush_acks(#state{gsig = Sig} = State) ->
    try yuzu_gw_guardian_signal:flush_acks(Sig) of
        Sig1 -> State#state{gsig = Sig1}
    catch
        Class:Reason ->
            yuzu_gw_safe_call:warn_limited(guardian_ack_flush_failed,
                                           "Sending the guardian acks failed: ~p:~p",
                                           [Class, Reason]),
            State
    end.

%% The reading of the replay gate (#10803). A replay may go when all of these hold:
%%   1. this process is running (not stopping or flushing);
%%   2. the aggregate breaker is closed, or half_open with a Guardian forward delivered in the last
%%      30 s (on a single endpoint Guardian traffic can open the breaker and nothing on a quiet
%%      node closes it, hp-3: a delivered Guardian forward is the evidence the endpoint answers);
%%   3. some upstream call succeeded in the last 30 s, a heartbeat flush included (guardian_last_ok/1);
%%   4. no failure is SHARED: no failing head classifies `none' (guardian_try_class/4). A head that
%%      others deliver around (strong) or the only failing agent (weak) is that agent's own fault
%%      and does not shut the gate for the node (perf-1, UP-28).
%% When only condition 4 fails the gate is `probe': one replay in 30 s, so two failing agents on
%% a quiet node cannot hold it shut by themselves (the probe's own delivery turns their heads
%% strong). A closed gate sends no replay; holds are not gated. Closed too without a hold table.
%% An INVALID_ARGUMENT answer is not a condition: it ends its own report (lost{rejected}) and
%% leaves the gate as it was.
-spec guardian_signal_gate(#state{}, integer()) ->
    {yuzu_gw_guardian_signal:gate(), yuzu_gw_guardian_signal:gate_reason()}.
guardian_signal_gate(#state{mode = running} = State, Now) ->
    case guardian_gate_breaker(State, Now) of
        false ->
            {closed, breaker};
        true ->
            case guardian_healthy(guardian_last_ok(State), Now) of
                false ->
                    {closed, no_recent_success};
                true ->
                    try
                        #{count := Held, bytes := Bytes} = yuzu_gw_guardian_store:counts(),
                        #{max := Max, max_bytes := MaxBytes} = yuzu_gw_guardian_store:limits(),
                        Open = #{held => Held, bytes => Bytes, max => Max, max_bytes => MaxBytes},
                        case guardian_shared_failure(State) of
                            true  -> {Open#{probe => true}, shared_failure};
                            false -> {Open, open}
                        end
                    catch error:badarg -> {closed, no_table}
                    end
            end
    end;
guardian_signal_gate(_State, _Now) ->
    {closed, stopping}.

guardian_gate_breaker(#state{cb_state = closed}, _Now) ->
    true;
guardian_gate_breaker(#state{cb_state = half_open, gdeliv = [{Ms, _Agent} | _]}, Now) ->
    Now - Ms =< ?GUARDIAN_HEALTHY_WINDOW_MS;
guardian_gate_breaker(_State, _Now) ->
    false.

%% Whether any failing head's failure is shared (classifies `none'): the replay of one agent
%% would not show the others' failures to be their own.
guardian_shared_failure(#state{gfirst = First, gdeliv = Deliv}) ->
    shared_failure(maps:next(maps:iterator(First)), First, Deliv).

shared_failure(none, _First, _Deliv) ->
    false;
shared_failure({Seq, {AgentId, _Ms}, Next}, First, Deliv) ->
    case guardian_try_class(AgentId, Seq, First, Deliv) of
        none -> true;
        _    -> shared_failure(maps:next(Next), First, Deliv)
    end.

%% The owed gauges: agents the gateway owes a replay (owed or asked), the age of the longest
%% owed one, the ones gone three rounds unanswered and the ones that keep no copy. All 0 with
%% no table or nothing owed. Every count is read from the rows.
emit_guardian_owed() ->
    Agents = yuzu_gw_guardian_store:owed_count(),
    Oldest = case Agents of
                 0 -> 0;
                 _ -> case yuzu_gw_guardian_store:owed_oldest_ms() of
                          undefined -> 0;
                          Since     -> max(0, erlang:monotonic_time(millisecond) - Since) / 1000
                      end
             end,
    telemetry:execute([yuzu, gw, guardian, owed],
                      #{agents => Agents, oldest_age_seconds => Oldest,
                        unanswered => yuzu_gw_guardian_store:unanswered_count(),
                        no_custody => yuzu_gw_guardian_store:no_custody_count()}, #{}).

%% The hold's gauges: entries and bytes held, the age of the oldest, the drain window.
emit_guardian_held(#state{gwin = Win}) ->
    Now = erlang:monotonic_time(millisecond),
    %% No table (this process started without the supervisor that owns it): nothing
    %% is held, and every forward is refused as unavailable.
    try yuzu_gw_guardian_store:counts() of
        #{count := Held, bytes := Bytes} ->
            Oldest = case yuzu_gw_guardian_store:oldest() of
                         none                        -> 0;
                         {_, _, Admitted, _InFlight} -> max(0, Now - Admitted) / 1000
                     end,
            telemetry:execute([yuzu, gw, guardian, forward_held],
                              #{held => Held, bytes => Bytes, oldest_age_seconds => Oldest,
                                window => Win}, #{})
    catch error:badarg ->
        telemetry:execute([yuzu, gw, guardian, forward_held],
                          #{held => 0, bytes => 0, oldest_age_seconds => 0, window => Win}, #{})
    end.

%% One line per second at most, however many forwards fail.
log_guardian_failure(AgentId, Result) ->
    Shown = case public_result(Result) of
                {error, Reason}                        -> Reason;
                {ok, #{acknowledged := false}}         -> unacknowledged;
                {ok, _}                                -> ok
            end,
    yuzu_gw_safe_call:warn_limited(guardian_forward_failed,
                                   "Failed to forward guardian message for ~s: ~p",
                                   [yuzu_gw_env:log_text(AgentId), Shown]).

%% The held count, for the line terminate/2 writes: the table survives this process.
held_guardian_count() ->
    try maps:get(count, yuzu_gw_guardian_store:counts())
    catch error:_ -> 0
    end.

%% Answer every notify_settled/4 waiter whose key has no event held and no send
%% in flight (the half_open probe and every NOTIFY-ACK resend are in notify_pids
%% too). O(waiters x sends in flight); there are waiters only while restarted
%% agent owners recover.
%%
%% A settled key may still have a retry-set entry: a refused notice waiting for
%% its backoff, or due and queued (an entry given back to the pending store is
%% held, one being resent is in flight, so neither settles). It is cancelled
%% here, counted superseded, before the waiter is answered: the waiter's next
%% step presents the session to the server again (yuzu_gw_agent:try_recover/2),
%% and a resend of the predecessor's refused DISCONNECTED landing after that
%% would remove the session just recovered. A refused CONNECTED of the
%% predecessor is normally superseded already by the DISCONNECTED the successor
%% sent before it asked; either way none of the predecessor's notices is sent
%% after the successor's own. If the recovery then fails, what is lost is the
%% resend of a DISCONNECTED the server answered unknown_session: its route row,
%% if any, stops being routable when its lease runs out, as when the resend
%% window ends.
release_settled(#state{settle_waiters = W} = State) when map_size(W) =:= 0 ->
    State;
release_settled(#state{settle_waiters = W, notify_pending = Pending, notify_pids = Pids} = State) ->
    Settled = [K || K <- maps:keys(W), not yuzu_gw_notify_queue:is_held(K, Pending),
                    not key_in_flight(K, Pids)],
    State1 = lists:foldl(fun cancel_unacked/2, State, Settled),
    [[Ack ! {Ack, notify_settled} || Ack <- maps:get(K, W)] || K <- Settled],
    State1#state{settle_waiters = maps:without(Settled, W)}.

%% Start replay workers while there is work and room:
%%   - fewer workers than the replay cap (upstream_replay_concurrency, the
%%     regulator's replay sub-cap), or than one while the breaker is half_open:
%%     that one replay is the probe that decides whether it closes;
%%   - notify headroom: every adopted replay makes the agent re-send its
%%     CONNECTED, so the held notifications plus the replays in flight must
%%     stay under half of notify_pending_max (the rest is for real connects
%%     and disconnects). A replay held back by this resumes when a notify
%%     worker finishes.
%% An open breaker aborts the replay: the upstream went away again, and the
%% verdicts after it closes start a new one. Each worker is told the breaker generation,
%% so its result counts only if the breaker has not moved since.
pump_replay(#state{mode = Mode} = State) when Mode =/= running ->
    State;
pump_replay(#state{cb_state = open} = State) ->
    case replay_active(State) of
        true  -> abort_replay("circuit open", State);
        false -> State
    end;
pump_replay(#state{heal_replay = true, cb_state = closed, replay_walk = idle,
                   notify_pending = Pending, notify_pending_max = Max} = State) ->
    case yuzu_gw_notify_queue:size(Pending) < max(1, Max div 2) of
        true ->
            logger:info("A held CONNECTED notification was lost; replaying the "
                        "registrations so every agent re-sends its own"),
            pump_replay(start_full_replay(notify_loss, State#state{heal_replay = false}));
        false ->
            pump_replay_(State)
    end;
pump_replay(State) ->
    pump_replay_(State).

pump_replay_(State) ->
    case can_spawn_replay(State) of
        false ->
            maybe_finish_replay(State);
        true ->
            case next_replay_entry(State) of
                {none, State1} ->
                    maybe_finish_replay(State1);
                {error, unavailable, State1} ->
                    abort_replay("registry unavailable", State1);
                {Entry, State1} ->
                    pump_replay(start_replay_entry(Entry, State1))
            end
    end.

can_spawn_replay(#state{replay_pids = RPids, replay_limit = Limit, cb_state = CbState,
                        notify_pending = Pending, notify_pending_max = Max}) ->
    Cap = case CbState of half_open -> 1; _ -> Limit end,
    map_size(RPids) < Cap andalso
        yuzu_gw_notify_queue:size(Pending) + map_size(RPids) < max(1, Max div 2).

%% Pop the next entry: the queue first (verdict entries, then the current walk
%% chunk), then the next chunk of the walk.
next_replay_entry(#state{replay_queue = [Entry | Rest], replay_len = Len} = State) ->
    {Entry, set_replay_queue(State, Rest, Len - 1)};
next_replay_entry(#state{replay_queue = [], replay_walk = {walking, Cont, Left}} = State) ->
    case walk_chunk(Cont) of
        {[], '$end_of_table'} ->
            {none, end_walk(State)};
        {Rows, Next} ->
            Chunk = [{AgentId, SessionId, walk} || {AgentId, SessionId} <- Rows],
            N = length(Chunk),
            next_replay_entry(set_replay_queue(
                                State#state{replay_walk = {walking, Next, max(0, Left - N)}},
                                Chunk, N));
        unavailable ->
            {error, unavailable, end_walk(State)}
    end;
next_replay_entry(State) ->
    {none, State}.

%% One chunk of the walk: {AgentId, SessionId} of up to ?REPLAY_CHUNK rows. The
%% two columns are positions 1 and 4 of yuzu_gw_registry's row ({AgentId, Pid,
%% Node, SessionId, Plugins, ConnectedAt, Hostname, Stored}); the stored
%% request (position 8, or the owner-table row it names) is NOT read here, the
%% worker reads it through
%% yuzu_gw_registry:entries_for_sessions/1, so this process never holds more
%% than a chunk of small pairs. `unavailable' when the table is gone.
walk_chunk(start) ->
    MS = [{'$1', [{'>=', {size, '$1'}, 4}], [{{{element, 1, '$1'}, {element, 4, '$1'}}}]}],
    try ets:select(?AGENTS_TABLE, MS, ?REPLAY_CHUNK) of
        '$end_of_table' -> {[], '$end_of_table'};
        {Rows, Cont}    -> {Rows, Cont}
    catch error:badarg -> unavailable
    end;
walk_chunk('$end_of_table') ->
    {[], '$end_of_table'};
walk_chunk(Cont) ->
    try ets:select(Cont) of
        '$end_of_table' -> {[], '$end_of_table'};
        {Rows, Cont1}   -> {Rows, Cont1}
    catch error:badarg -> unavailable
    end.

end_walk(#state{replay_walk = {walking, _, _}} = State) ->
    _ = (catch ets:safe_fixtable(?AGENTS_TABLE, false)),
    State#state{replay_walk = idle,
                full_replay_ended = erlang:monotonic_time(millisecond)};
end_walk(#state{replay_walk = {pending, TRef, _}} = State) ->
    _ = erlang:cancel_timer(TRef),
    State#state{replay_walk = idle};
end_walk(State) ->
    State.

%% Spawn a worker for Entry, or skip it here when nothing can come of it: an
%% entry with an empty stored request, or a session replayed within the guard
%% window (a verdict and a walk can both name a session). The session is
%% stamped when its worker starts; a worker that sends nothing unstamps it.
start_replay_entry({AgentId, SessionId, Req} = Entry, #state{recent_replays = Recent} = State) ->
    case is_map(Req) andalso map_size(Req) =:= 0 of
        true ->
            logger:debug("Registration replay: skipping ~s (no stored request)",
                         [yuzu_gw_env:log_text(AgentId)]),
            emit_replay_outcome(skipped, 1),
            emit_queue_depth(replay_depth(State)),
            State;
        false ->
            case is_binary(SessionId) andalso maps:is_key(SessionId, Recent) of
                true ->
                    emit_replay_outcome(skipped, 1),
                    emit_queue_depth(replay_depth(State)),
                    State;
                false ->
                    spawn_replay(Entry, stamp_replayed(SessionId, State))
            end
    end.

%% Arm a full walk after the start jitter (a no-op when one is pending or
%% walking: see the replay_registrations cast).
start_full_replay(_Trigger, #state{replay_walk = Walk} = State) when Walk =/= idle ->
    State;
start_full_replay(Trigger, #state{replay_jitter_ms = Jitter} = State) ->
    Delay = case Jitter of 0 -> 0; _ -> rand:uniform(Jitter + 1) - 1 end,
    TRef = erlang:send_after(Delay, self(), replay_start),
    State#state{replay_walk = {pending, TRef, Trigger}}.

replay_active(#state{replay_queue = Q, replay_walk = Walk, replay_pids = RPids}) ->
    Q =/= [] orelse Walk =/= idle orelse map_size(RPids) > 0.

%% Drop everything still queued (and stop the walk). Workers in flight finish;
%% their results count only if the breaker generation has not moved.
abort_replay(Why, #state{replay_len = Len, replay_walk = Walk} = State) ->
    Left = Len + case Walk of {walking, _, W} -> W; _ -> 0 end,
    logger:warning("Registration replay aborted: ~s (~b agent(s) not yet re-proxied)",
                   [Why, Left]),
    emit_replay_outcome(aborted, Left),
    State1 = end_walk(set_replay_queue(State, [], 0)),
    emit_queue_depth(0),
    maybe_finish_replay(prune_recent_replays(State1)).

%% The replay is over when nothing is queued, the walk is done and no worker is
%% in flight: report its duration once, and forget stale guard stamps.
maybe_finish_replay(#state{replay_started = undefined} = State) ->
    State;
maybe_finish_replay(#state{replay_started = T0} = State) ->
    case replay_active(State) of
        true ->
            State;
        false ->
            Seconds = (erlang:monotonic_time(millisecond) - T0) / 1000,
            telemetry:execute([yuzu, gw, upstream, registration_replay_done],
                              #{seconds => Seconds}, #{}),
            prune_recent_replays(State#state{replay_started = undefined})
    end.

start_replay_clock(#state{replay_started = undefined} = State) ->
    State#state{replay_started = erlang:monotonic_time(millisecond)};
start_replay_clock(State) ->
    State.

%% Entries still to replay: queued, plus the rest of the walk (an estimate:
%% the table size when the walk started, less what was read since).
replay_depth(#state{replay_len = Len, replay_walk = {walking, _, Left}}) -> Len + Left;
replay_depth(#state{replay_len = Len}) -> Len.

emit_replay_outcome(_Outcome, 0) ->
    ok;
emit_replay_outcome(Outcome, Count) ->
    telemetry:execute([yuzu, gw, upstream, registration_replay_outcome],
                      #{count => Count}, #{outcome => Outcome}).

%% @doc A verdict's ids, cut to ?MAX_REPLAY_SESSION_IDS; `invalid' for anything
%% that is not a list (an improper list included).
bound_session_ids(Ids) when is_list(Ids) ->
    try lists:sublist(Ids, ?MAX_REPLAY_SESSION_IDS)
    catch error:_ -> invalid
    end;
bound_session_ids(_) ->
    invalid.

%% @doc The verdict of a bounded list: dropped while the circuit is open,
%% queued otherwise; and when it shows the server lost its state, a full replay
%% (maybe_full_replay/3).
replay_verdict(SessionIds, _Facts, #state{cb_state = open} = State) ->
    %% Drop, do not queue: the upstream is known to be down, so every replay
    %% RPC would fail fast anyway. The server lists these sessions again on a
    %% later heartbeat once it answers, so nothing is lost but time.
    Count = length(SessionIds),
    emit_verdict_dropped(circuit_open, Count),
    logger:debug("Registration replay: heartbeat verdict named ~b session(s) "
                 "while the circuit is open; dropped", [Count]),
    State;
replay_verdict(SessionIds, Facts, State) ->
    %% closed or half_open. half_open queues on purpose: the first replay
    %% RPC is the probe that decides whether the breaker closes. The listed
    %% sessions go first; a full walk started here skips them (they are stamped
    %% replayed when their workers start).
    maybe_full_replay(maps:get(unknown, Facts), Facts, enqueue_sessions(SessionIds, State)).

%% @doc The verdict facts replay_sessions/2 passes, read with defaults: a batch
%% size that is not a non-negative integer is unknown (no ratio evidence), and
%% only `true' is truncated.
verdict_facts(Verdict) when is_map(Verdict) ->
    #{batch => case maps:get(batch, Verdict, undefined) of
                   B when is_integer(B), B >= 0 -> B;
                   _ -> undefined
               end,
      truncated => maps:get(truncated, Verdict, false) =:= true,
      unknown => case maps:get(unknown, Verdict, undefined) of
                     U when is_integer(U), U >= 0 -> U;
                     _ -> undefined
                 end};
verdict_facts(_) ->
    #{batch => undefined, truncated => false, unknown => undefined}.

%% @doc Start a full replay when the verdict is evidence that the server lost
%% its state (see the module doc): the server counted at least one
%% directory-unknown session and truncated its list, or it counted at least half
%% of the batch and at least verdict_floor/1 sessions; and no full
%% replay ended within ?FULL_REPLAY_COOLDOWN_MS. In a large fleet one unknown
%% session says that agent is unknown, not that the server forgot everyone, so
%% the evidence needed grows with the fleet; in a small one a full replay costs
%% little more than the targeted one, and it spares the rest of the fleet a wait
%% of up to one heartbeat interval for their own heartbeats to be listed.
maybe_full_replay(Unknown, #{batch := Batch, truncated := Truncated}, State)
  when is_integer(Unknown), Unknown > 0 ->
    Evidence = Truncated orelse
        (is_integer(Batch) andalso Batch > 0 andalso Unknown * 2 >= Batch
         andalso Unknown >= verdict_floor(agents_held())),
    case Evidence andalso cooled_down(State) of
        true ->
            logger:info("Registration replay: the route directory does not know ~b of the ~s "
                        "session(s) of a heartbeat batch~s; replaying every agent",
                        [Unknown, case Batch of undefined -> "?"; _ -> integer_to_list(Batch) end,
                         case Truncated of true -> " (list truncated)"; false -> "" end]),
            start_full_replay(server_lost_state, State);
        false ->
            State
    end;
%% No directory-unknown session in the verdict (every listed id is replay-only,
%% #9214), or the server did not say: no evidence the server lost its state.
maybe_full_replay(_Unknown, _Facts, State) ->
    State.

%% @doc The fewest unknown sessions in one verdict that count as evidence the
%% server lost its state: one per 64 agents this node holds, at least 1 and at
%% most 16. At 5,000 agents a 1 s batch carries about 170 heartbeats (agents
%% heartbeat every 30 s), so a restarted server lists far more than 16; a
%% session the server dropped on its own is one or two.
-spec verdict_floor(non_neg_integer()) -> pos_integer().
verdict_floor(Agents) ->
    max(1, min(16, Agents div 64)).

agents_held() ->
    case ets:info(?AGENTS_TABLE, size) of
        N when is_integer(N) -> N;
        undefined -> 0
    end.

cooled_down(#state{full_replay_ended = undefined}) ->
    true;
cooled_down(#state{full_replay_ended = Ended}) ->
    erlang:monotonic_time(millisecond) - Ended >= ?FULL_REPLAY_COOLDOWN_MS.

%% @doc Queue the entries for the sessions a heartbeat verdict named (#1197).
%% Ids are resolved to entries by session (yuzu_gw_registry:
%% entries_for_sessions/1), and each pop is re-verified by agent
%% (lookup_local_session/1): two decisions, two keys.
%%
%% Per entry, in the order of the ids given (a heartbeat verdict arrives sorted
%% by session id: the buffer sorts it, so the queue order is by session id, not
%% the order the server listed), the first rule that applies wins:
%%   - the agent is already queued: skipped. One pending entry per agent, so
%%     a second session for the same agent is not queued; the earlier entry
%%     is skipped as stale at its pop and the new session is listed again by
%%     the agent's next heartbeat.
%%   - the session was replayed within the guard window: skipped. The verdict
%%     was computed before that replay landed.
%%   - the queue is at its cap: dropped and counted (queue_full; the heartbeat
%%     buffer also counts queue_full when it skips the cast because this
%%     process's mailbox is long).
%%   - otherwise appended.
%% The first two are deduplication, not loss, and are not counted as drops.
%% Ids this node does not hold are counted as not_local. Membership is
%% checked against a map built once from the queue, so a verdict costs O(k)
%% for the queue and the k ids, never O(k) per id.
%%
%% When anything was appended: one registration_replay_triggered event, the
%% queue depth is reported (so the gauge is not stale until the first pop),
%% and the caller's settle/1 pumps the new entries into replay workers. The
%% log line carries counts only, never ids.
-spec enqueue_sessions([binary()], #state{}) -> #state{}.
enqueue_sessions(SessionIds, State0) ->
    #state{replay_queue = Queue, replay_len = QueueLen, recent_replays = Recent,
           replay_queue_max = Max} = State = prune_recent_replays(State0),
    Entries = yuzu_gw_registry:entries_for_sessions(SessionIds),
    NotLocal = length(SessionIds) - length(Entries),
    QueuedAgents = maps:from_keys([AgentId || {AgentId, _, _} <- Queue], true),
    {RevAppended, _, Size, AlreadyQueued, WithinGuard, QueueFull} =
        lists:foldl(
          fun({AgentId, SessionId, _} = Entry, {Rev, Agents, Len, Dup, Guarded, Full}) ->
              case {maps:is_key(AgentId, Agents), maps:find(SessionId, Recent), Len >= Max} of
                  {true, _, _} ->
                      {Rev, Agents, Len, Dup + 1, Guarded, Full};
                  {false, {ok, _}, _} ->
                      {Rev, Agents, Len, Dup, Guarded + 1, Full};
                  {false, error, true} ->
                      {Rev, Agents, Len, Dup, Guarded, Full + 1};
                  {false, error, false} ->
                      {[Entry | Rev], Agents#{AgentId => true}, Len + 1, Dup, Guarded, Full}
              end
          end,
          {[], QueuedAgents, QueueLen, 0, 0, 0}, Entries),
    emit_verdict_dropped(not_local, NotLocal),
    emit_verdict_dropped(queue_full, QueueFull),
    Appended = Size - QueueLen,
    Level = case Appended of 0 -> debug; _ -> info end,
    logger:log(Level, "Registration replay: heartbeat verdict named ~b session(s); "
                      "queued ~b, not local ~b, already queued ~b, within guard ~b, "
                      "queue full ~b",
               [length(SessionIds), Appended, NotLocal, AlreadyQueued, WithinGuard, QueueFull]),
    case RevAppended of
        [] ->
            State;
        _ ->
            telemetry:execute([yuzu, gw, upstream, registration_replay_triggered],
                              #{count => 1}, #{trigger => heartbeat}),
            State1 = set_replay_queue(State, Queue ++ lists:reverse(RevAppended), Size),
            emit_queue_depth(replay_depth(State1)),
            %% The caller (the cast handler) settles: the pump starts the new
            %% entries at once if a worker slot is free.
            start_replay_clock(State1)
    end.

%% @doc Record that SessionId is being replayed now. An entry seeded with no
%% session (the register_agent/5 back-compat path) has nothing a verdict could
%% name, so it is not stamped.
stamp_replayed(SessionId, #state{recent_replays = Recent} = State) when is_binary(SessionId) ->
    State#state{recent_replays = Recent#{SessionId => erlang:monotonic_time(millisecond)}};
stamp_replayed(_SessionId, State) ->
    State.

%% @doc Forget guard stamps older than the guard window.
prune_recent_replays(#state{recent_replays = Recent, session_guard_ms = Guard} = State) ->
    Cutoff = erlang:monotonic_time(millisecond) - Guard,
    State#state{recent_replays = maps:filter(fun(_, Stamp) -> Stamp > Cutoff end, Recent)}.

%% @doc Report the replay queue depth without counting a replay: a
%% registration_replay event with replayed = 0 sets the gauge and adds
%% nothing to the replay counter. Called on append, skip and abort, so the
%% gauge is not stale between replay RPCs (do_replay_one/6 reports its own).
emit_queue_depth(Depth) ->
    telemetry:execute([yuzu, gw, upstream, registration_replay],
                      #{replayed => 0, queue_depth => Depth}, #{}).

%% @doc Count session ids from a verdict that were not queued, by reason
%% (not_local | circuit_open | queue_full). A zero count emits nothing.
emit_verdict_dropped(_Reason, 0) ->
    ok;
emit_verdict_dropped(Reason, Count) ->
    telemetry:execute([yuzu, gw, heartbeat, verdict_dropped],
                      #{count => Count}, #{reason => Reason}).

%% @doc The server's reject_reason, as log text.
reject_reason_for_log(Response) ->
    yuzu_gw_env:log_text(maps:get(reject_reason, Response, <<>>)).

%%%===================================================================
%%% Internal — RPC execution
%%%===================================================================

%% Map each GatewayUpstream RPC to its protobuf input/output message types.
rpc_types('ProxyRegister')      -> {'yuzu.agent.v1.RegisterRequest',
                                    'yuzu.agent.v1.RegisterResponse'};
rpc_types('ProxyInventory')     -> {'yuzu.agent.v1.InventoryReport',
                                    'yuzu.agent.v1.InventoryAck'};
rpc_types('NotifyStreamStatus') -> {'yuzu.gateway.v1.StreamStatusNotification',
                                    'yuzu.gateway.v1.StreamStatusAck'};
rpc_types('BatchHeartbeat')     -> {'yuzu.gateway.v1.BatchHeartbeatRequest',
                                    'yuzu.gateway.v1.BatchHeartbeatResponse'};
rpc_types('ForwardGuardianMessage') -> {'yuzu.gateway.v1.ForwardGuardianRequest',
                                        'yuzu.gateway.v1.ForwardGuardianAck'}.

%% @doc Like do_rpc/6 for the registration-replay path (HA WS-4 4.1): attaches the
%% agent's EXISTING session id as the `x-yuzu-session-id' request header, through
%% the client's metadata argument (yuzu_grpc_client:unary/5). Undefined/empty
%% SessionId (the register_agent/5 back-compat path) sends the request with no
%% such header, same as before this change. A replay is idempotent, so it fails
%% over once to another closed endpoint (#5648).
do_rpc_replay(Method, Request, Tag, SessionId, Snap) ->
    Metadata = case SessionId of
                   Id when is_binary(Id), Id =/= <<>> -> #{<<"x-yuzu-session-id">> => Id};
                   _                                  -> #{}
               end,
    Until = erlang:monotonic_time(millisecond) + 2 * ?DEFAULT_RPC_TIMEOUT_MS,
    do_rpc(Method, Request, Tag, Metadata, ?DEFAULT_RPC_TIMEOUT_MS,
           #{probe => true, failover => {until, Until}, snap => Snap}).

%% @doc One upstream call, planned against the endpoint breakers (#5648). Mode:
%%   probe     true: the call may take a half_open endpoint's probe token (a caller
%%             that reports its result to the breaker); false: it never does
%%   failover  `{until, Deadline}': a failure that counts against the breaker is
%%             tried once more on another endpoint whose breaker is closed, if
%%             that leaves MIN_USEFUL_MS before Deadline (monotonic ms); `none'
%%   snap      the endpoint generations to fence with (a worker this process
%%             started passes the ones it read from its own record); default: read
%%             now from the endpoint cell
%%   plan      a plan made by the caller (the half_open notification probe)
%% Answers {Result, Info}: the result as rpc_result(), and what the call knows of
%% its endpoints (rpc_info()). `{error, circuit_open}' with ep `skip' means no call
%% was made (no endpoint may be used).
-spec do_rpc(atom(), map(), atom(), map(), pos_integer(), map()) -> {rpc_result(), rpc_info()}.
do_rpc(Method, Request, Tag, Metadata, Timeout, Mode) ->
    case plan_for(Mode, Timeout) of
        circuit_open ->
            {{error, circuit_open}, #{ep => skip, targets => [], snap => #{}, probe => undefined,
                                      token => 0}};
        Plan ->
            Out = do_rpc_planned(Method, Request, Tag, Metadata, Timeout, Plan),
            failover(Method, Request, Tag, Metadata, Timeout, Mode, Out)
    end.

plan_for(#{plan := Plan}, _Timeout) ->
    Plan;
plan_for(Mode, Timeout) ->
    %% A live call (no failover) may take a half_open endpoint's probe only when no
    %% endpoint is closed: while one is, only an idempotent call, which fails over
    %% when the probe fails, spends its attempt on a possibly hung endpoint.
    Probe = case {maps:get(probe, Mode, false), maps:get(failover, Mode, none)} of
                {true, none} -> any_if_none_closed;
                {true, _}    -> true;
                {false, _}   -> false
            end,
    case call_plan(Probe, Timeout) of
        circuit_open -> circuit_open;
        Plan         -> case Mode of
                            #{snap := Snap} -> Plan#{snap := Snap};
                            _               -> Plan
                        end
    end.

%% Which endpoints a call may use, from the published endpoint breakers. With one
%% endpoint (or none published) it is always that endpoint: the proxy gate has
%% decided already, and every call passes while half_open, as ever. With several: the
%% endpoints whose breaker is closed are the targets and the others are avoided,
%% except that a caller allowed to probe takes the probe token of one half_open
%% endpoint and is sent to that endpoint alone. No endpoint may be used:
%% `circuit_open'.
call_plan(Probe, Timeout) ->
    case ep_view() of
        {N, Eps} when N > 1 ->
            Snap = maps:from_list([{E, Gen} || {E, _, Gen} <- Eps]),
            All = [E || {E, _, _} <- Eps],
            Closed = [E || {E, closed, _} <- Eps],
            Half = [E || {E, half_open, _} <- Eps],
            MayProbe = Probe =:= true orelse (Probe =:= any_if_none_closed andalso Closed =:= []),
            case MayProbe andalso first_token(Half, Timeout + ?PROBE_TOKEN_SLACK_MS) of
                {ok, PE, Token} ->
                    #{avoid => All -- [PE], targets => [PE], snap => Snap, probe => PE,
                      token => Token};
                _ when Closed =:= [] ->
                    circuit_open;
                _ ->
                    #{avoid => All -- Closed, targets => Closed, snap => Snap, probe => undefined}
            end;
        {_, Eps} ->
            #{avoid => [], targets => [1],
              snap => maps:from_list([{E, Gen} || {E, _, Gen} <- Eps]), probe => undefined};
        undefined ->
            #{avoid => [], targets => [1], snap => #{}, probe => undefined}
    end.

%% One failover (see do_rpc/6): after a failure that counts against the breaker,
%% the call is made once more on another closed endpoint, if time is left. The
%% failed attempt is handed to the breaker before the retry is made.
failover(Method, Request, Tag, Metadata, Timeout, #{failover := {until, Deadline}} = Mode,
         {Result, Info} = Out) ->
    case is_breaker_failure(Result) andalso failover_endpoint(Info) of
        {ok, Target, All, Snap} ->
            Left = Deadline - erlang:monotonic_time(millisecond),
            case Left >= ?MIN_USEFUL_MS of
                true ->
                    %% The failed attempt is charged NOW, not with the retry's result:
                    %% a probe token it holds is released at once, and the endpoint's
                    %% breaker does not wait a whole retry to hear of it.
                    gen_server:cast(?SERVER, {rpc_result, 0, Result, Info}),
                    Plan = #{avoid => All -- [Target], targets => [Target],
                             snap => maps:get(snap, Mode, Snap), probe => undefined},
                    do_rpc_planned(Method, Request, Tag, Metadata, min(Timeout, Left), Plan);
                false ->
                    Out
            end;
        _ ->
            Out
    end;
failover(_Method, _Request, _Tag, _Metadata, _Timeout, _Mode, Out) ->
    Out.

%% Another endpoint whose breaker is closed (never half_open), other than the ones
%% the failed attempt was charged to.
failover_endpoint(Info) ->
    case ep_view() of
        {N, Eps} when N > 1 ->
            Charged = case maps:get(ep, Info) of
                          none -> maps:get(targets, Info);
                          E    -> [E]
                      end,
            case [E || {E, closed, _} <- Eps, not lists:member(E, Charged)] of
                [Target | _] ->
                    {ok, Target, [E || {E, _, _} <- Eps],
                     maps:from_list([{E, Gen} || {E, _, Gen} <- Eps])};
                [] ->
                    false
            end;
        _ ->
            false
    end.

%% Timeout is the whole call in ms (the client also sends it upstream as
%% grpc-timeout, so the server can stop working on a call nobody waits for).
do_rpc_planned(Method, Request, Tag, Metadata, Timeout, Plan) ->
    {InputType, OutputType} = rpc_types(Method),
    Def = #{marshal   => fun(Msg) -> encode_request(Msg, InputType) end,
            unmarshal => fun(Bin) -> gateway_pb:decode_msg(Bin, OutputType) end},
    Path = <<"/yuzu.gateway.v1.GatewayUpstream/", (atom_to_binary(Method, utf8))/binary>>,
    StartTime = erlang:monotonic_time(millisecond),
    Raw = try yuzu_grpc_client:unary(Metadata, Path, Request, Def,
                                     #{channel => ?UPSTREAM_CHANNEL, timeout => Timeout,
                                       report_conn => true, report_endpoint => true,
                                       avoid => maps:get(avoid, Plan, [])})
          catch
              %% The stacktrace is dropped on purpose: a frame prints its
              %% argument list (the request, with its credentials) in the
              %% crash report if this exception reaches the gen_server.
              %% Only the class and the redacted reason are kept.
              error:{?LOCAL_ENCODE_FAILED, Class, Why} ->
                  %% Raised by encode_request/2 below, with the reason already
                  %% redacted: the request never left this process.
                  {rpc_exception, local, Class, Why};
              Class:Why ->
                  {rpc_exception, remote, Class, redact_why(Why)}
          end,
    %% The endpoint the client answers with on every result shape; a result
    %% without one (an old-shape mock) is endpoint 1. An exception out of the client
    %% names none, so it is charged to every endpoint the call was allowed to use (the
    %% attempted endpoint is not known to this process once the client has raised).
    {Ep, Result} = case Raw of
                       {endpoint, E, R}       -> {E, R};
                       {rpc_exception, _, _, _} -> {none, Raw};
                       Other                  -> {1, Other}
                   end,
    Info = #{ep => Ep, targets => maps:get(targets, Plan), snap => maps:get(snap, Plan),
             probe => maps:get(probe, Plan), avoid => maps:get(avoid, Plan, []),
             timeout => Timeout, timed_out => timed_out(Result),
             token => maps:get(token, Plan, 0)},
    {classify_rpc(Method, Tag, Result, StartTime), Info}.

%% The call ran out of its time: at the client, or at the server, which read the
%% same limit from grpc-timeout and answered first.
timed_out({error, timeout}) -> true;
timed_out({error, {?GRPC_STATUS_BIN_DEADLINE_EXCEEDED, _Message}, _Trailers}) -> true;
timed_out(_Result) -> false.

classify_rpc(Method, Tag, Result, StartTime) ->
    Duration = erlang:monotonic_time(millisecond) - StartTime,
    case Result of
        {rpc_exception, Origin, Class1, Why1} ->
            %% A local encode failure is counted under its own code, so a
            %% systematic encoder fault (every Register answered INTERNAL while the
            %% breaker stays closed) can be told from an exception out of the
            %% client or the transport, which keeps `exception' and does open the
            %% breaker.
            telemetry:execute([yuzu, gw, upstream, rpc_error],
                              #{count => 1},
                              #{rpc_name => atom_to_binary(Tag, utf8),
                                code => case Origin of
                                            local  -> <<"encode">>;
                                            remote -> <<"exception">>
                                        end}),
            yuzu_gw_safe_call:warn_limited(rpc_raised, "Upstream RPC ~s raised ~p:~p",
                                           [Method, Class1, Why1]),
            case Origin of
                %% Never reaches the breaker (record_result/2 ignores it).
                local  -> {local_error, {Class1, Why1}};
                remote -> {error, exception_reason(Class1, Why1)}
            end;
        {ok, Response, _Headers} ->
            telemetry:execute([yuzu, gw, upstream, rpc_latency],
                              #{duration_ms => Duration},
                              #{rpc_name => atom_to_binary(Tag, utf8)}),
            {ok, Response};
        {error, {Status, Message}, _Trailers} ->
            %% HA WS-4 4.4 fix: yuzu_grpc_client:unary/5's error shape for
            %% a genuine (non-transport) grpc status is a 3-element tuple —
            %% `error`, the `{Status, Message}` pair, and the trailers map
            %% (the shape its predecessor grpcbox_client defined, kept so
            %% these clauses did not change; yuzu_grpc_client:status/4) —
            %% not the 2-element `{error, {Status, Message, Trailers}}` this
            %% clause used to match. That mismatch meant this clause could
            %% NEVER fire: any real upstream grpc-status error (anything
            %% other than a transport-level `{error, Reason}`) fell through
            %% to neither clause and crashed this gen_server with a
            %% case_clause exception. Unreachable before this slice — every
            %% pre-4.4 ProxyRegister/NotifyStreamStatus/etc. failure the
            %% gateway could receive was either OK or a transport-level
            %% error (connection refused, TLS failure, timeout) — but HA
            %% WS-4 4.4 is the first caller to make the server return a
            %% real, deliberate non-OK grpc status (FAILED_PRECONDITION) on
            %% this RPC, so this had to be fixed to ship that feature at
            %% all. `Status` is the raw `grpc-status` trailer value, a
            %% binary digit string (`?GRPC_STATUS_BIN_*` in yuzu_grpc_client.hrl), e.g.
            %% `<<"9">>` for FAILED_PRECONDITION — never an atom.
            telemetry:execute([yuzu, gw, upstream, rpc_error],
                              #{count => 1},
                              #{rpc_name => atom_to_binary(Tag, utf8),
                                code => Status}),
            case is_request_fault(Status) of
                true ->
                    %% Provoked by the request, so by whoever sent it: limited.
                    yuzu_gw_safe_call:warn_limited(rpc_answered_error,
                                                   "Upstream RPC ~s failed: ~p ~s",
                                                   [Method, Status, yuzu_gw_env:log_text(Message)]);
                false ->
                    logger:warning("Upstream RPC ~s failed: ~p ~s",
                                   [Method, Status, yuzu_gw_env:log_text(Message)])
            end,
            {error, {Status, Message}};
        {http_error, {Status, _}, _Trailers} ->
            %% HA WS-4 4.4 round-2 review fix (consistency-auditor c-1 /
            %% chaos-injector CH-2): a FOURTH real unary/5
            %% return shape (the `{http_error, Status, Meta}` result of
            %% yuzu_grpc_client, as grpcbox_client's was) for a non-grpc-layer HTTP error
            %% (e.g. a stripped/mangled response from something in front of
            %% the actual gRPC service) — same crash-class gap as the
            %% `{error, {Status, Message}, Trailers}` fix above, and left
            %% unclosed by that fix despite sharing its root cause. Never
            %% observed in practice (the gateway talks to the C++ server
            %% directly, no intermediary), but cheap to close now rather
            %% than chase a `case_clause` crash in production later.
            telemetry:execute([yuzu, gw, upstream, rpc_error],
                              #{count => 1},
                              #{rpc_name => atom_to_binary(Tag, utf8),
                                code => Status}),
            logger:warning("Upstream RPC ~s failed with HTTP-level error: ~p", [Method, Status]),
            {error, {internal, iolist_to_binary(io_lib:format("http_error ~p", [Status]))}};
        {error, too_many_streams} ->
            %% gun refused to open the stream: the connection is at the server's
            %% SETTINGS_MAX_CONCURRENT_STREAMS (RFC 9113 5.1.2). Nothing was
            %% sent. Counted under its own code; the proxied calls and replays
            %% wait and try again without telling the breaker, and the other
            %% lanes count it like any failed send (see the module doc).
            telemetry:execute([yuzu, gw, upstream, rpc_error],
                              #{count => 1},
                              #{rpc_name => atom_to_binary(Tag, utf8),
                                code => <<"too_many_streams">>}),
            {error, too_many_streams};
        {error, {connection_lost, Conn}} when is_pid(Conn) ->
            %% The connection the call ran on closed or went away: the breaker
            %% counts this connection once (record_result/2), and the caller sees
            %% the same internal error as for any transport failure.
            telemetry:execute([yuzu, gw, upstream, rpc_error],
                              #{count => 1},
                              #{rpc_name => atom_to_binary(Tag, utf8),
                                code => connection_lost}),
            {error, {connection_lost, Conn}};
        {error, Reason} ->
            %% R-3 (#1243): emit a DISTINCT metric for a TLS handshake failure
            %% (cert expiry / CA rotation / wrong-SAN / unreadable cert) so it is
            %% not lost in the generic rpc_error → circuit-open noise. The generic
            %% rpc_error still fires too (the circuit breaker keys off it).
            case classify_tls_error(Reason) of
                {true, Kind} ->
                    telemetry:execute([yuzu, gw, upstream, tls_handshake_failure],
                                      #{count => 1},
                                      #{rpc_name => atom_to_binary(Tag, utf8), kind => Kind}),
                    logger:warning("Upstream RPC ~s TLS handshake failure (~s): ~p",
                                   [Method, Kind, Reason]);
                {false, _} ->
                    ok
            end,
            telemetry:execute([yuzu, gw, upstream, rpc_error],
                              #{count => 1},
                              #{rpc_name => atom_to_binary(Tag, utf8),
                                code => Reason}),
            {error, {internal, iolist_to_binary(io_lib:format("~p", [Reason]))}}
    end.

%% The request encoder handed to the gRPC client. grpcbox runs it in the calling
%% process, after a connection was obtained and before anything is sent, so an
%% exception from it is local: it is re-raised under a tag only this module
%% raises (a server answer cannot carry it), with the reason redacted, so do_rpc
%% can tell it from an exception of the client or the transport.
encode_request(Msg, InputType) ->
    try gateway_pb:encode_msg(Msg, InputType) of
        Bin when byte_size(Bin) > ?MAX_REQUEST_BYTES ->
            %% Raised from the `of' branch, so the catch below does not see it.
            erlang:error({?LOCAL_ENCODE_FAILED, error, request_too_large});
        Bin ->
            Bin
    catch Class:Why ->
        erlang:error({?LOCAL_ENCODE_FAILED, Class, redact_why(Why)})
    end.

%% @doc The streams the gateway's lanes other than the permit pools can hold
%% open upstream at once: stream-status notifications, Guardian forwards and the
%% heartbeat flush. yuzu_gw_upstream_regulator keeps them out of the server's
%% capacity before it sizes the register and inventory pools. (A planned stop's
%% last gasp sends up to STOP_NOTIFY_INFLIGHT notifications, but by then every
%% permit is refused.)
-spec reserved_streams() -> pos_integer().
reserved_streams() ->
    ?MAX_NOTIFY_INFLIGHT + ?MAX_GUARDIAN_INFLIGHT + ?HEARTBEAT_FLUSH_STREAMS.

%% @doc The result as the callers of proxy_register/1 and proxy_inventory/1 and
%% the log lines of the workers see it: a local encode exception reads as the
%% same `{error, {internal, <<"rpc exception ...">>}}' as before. Only the breaker
%% bookkeeping tells them apart.
-spec public_result(rpc_result()) -> {ok, term()} | {error, term()}.
public_result({local_error, {Class, Why}}) ->
    {error, exception_reason(Class, Why)};
public_result({error, {connection_lost, _Conn}}) ->
    {error, {internal, <<"connection_lost">>}};
public_result(Result) ->
    Result.

is_request_fault(Status) when ?IS_REQUEST_FAULT(Status) -> true;
is_request_fault(_Status) -> false.

exception_reason(Class, Why) ->
    {internal, iolist_to_binary(io_lib:format("rpc exception ~p:~p", [Class, Why]))}.

%% @private Classify whether an upstream transport error is a TLS handshake
%% failure, returning {true, KindBin} (the alert/cause, for the metric label) or
%% {false, _}. gun/ssl surface these as nested {tls_alert, {Alert,_}} or
%% {options,_} terms (e.g. {shutdown,{tls_alert,{unknown_ca,_}}}); search a
%% bounded depth so an arbitrary error term can't loop. R-3 (#1243).
-spec classify_tls_error(term()) -> {boolean(), binary()}.
classify_tls_error(Term) ->
    classify_tls_error(Term, 4).

classify_tls_error(_Term, 0) ->
    {false, <<>>};
classify_tls_error({tls_alert, {Alert, _}}, _D) when is_atom(Alert) ->
    {true, atom_to_binary(Alert, utf8)};
classify_tls_error({tls_alert, Alert}, _D) when is_atom(Alert) ->
    {true, atom_to_binary(Alert, utf8)};
classify_tls_error({options, _}, _D) ->
    {true, <<"bad_tls_options">>};
classify_tls_error(T, D) when is_tuple(T) ->
    classify_tls_error_list(tuple_to_list(T), D);
classify_tls_error(L, D) when is_list(L) ->
    classify_tls_error_list(L, D);
classify_tls_error(_Other, _D) ->
    {false, <<>>}.

classify_tls_error_list([], _D) ->
    {false, <<>>};
classify_tls_error_list([H | Rest], D) ->
    case classify_tls_error(H, D - 1) of
        {true, _} = R -> R;
        {false, _}    -> classify_tls_error_list(Rest, D)
    end.

ensure_binary(undefined) -> <<>>;
ensure_binary(B) when is_binary(B) -> B;
ensure_binary(L) when is_list(L) -> list_to_binary(L).
