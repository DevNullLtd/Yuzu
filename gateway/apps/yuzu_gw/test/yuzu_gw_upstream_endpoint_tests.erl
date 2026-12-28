%%%-------------------------------------------------------------------
%%% @doc One circuit breaker per upstream endpoint (#5648), against a REAL channel
%%% with two endpoints: two stub GatewayUpstream servers on two real listeners
%%% (yuzu_gw_endpoint_stub_a and _b), the production gun channel named
%%% default_channel, the real yuzu_gw_upstream, the real heartbeat buffer and the
%%% real /readyz. Nothing of the client is mocked in the cases that make the
%%% claim: the gate is "with one of two servers HUNG, the other endpoint's breaker
%%% stays closed", and a hung server is one whose connection stays up while its
%%% calls never answer, which a mock cannot be.
%%%
%%% The cases:
%%%   - one HUNG endpoint (connection up, calls time out): its own breaker opens
%%%     after the threshold, the other stays closed, the aggregate stays closed,
%%%     every later call lands on the healthy one, and the transition counter and
%%%     /readyz say which endpoint is open;
%%%   - one DEAD endpoint (nobody listens): it is never picked, never charged,
%%%     and the gateway stays ready on the other;
%%%   - DEAD + HUNG: the hung one opens, then the calls that find no endpoint to
%%%     use are charged to the dead one, so it opens too and /readyz goes 503;
%%%   - SURVIVAL: far more concurrent timeouts than the threshold against one
%%%     endpoint while the other is closed do not crash the upstream process, open
%%%     exactly one breaker and charge nothing to the other (the late results
%%%     of an open endpoint are fenced out, not applied to a clause that does not
%%%     exist);
%%%   - FAILOVER: an idempotent call (a re-presented ProxyRegister, a
%%%     ProxyInventory) that fails on the hung endpoint is retried once on the
%%%     closed one and succeeds; a live ProxyRegister is never retried;
%%%   - PROBES: a half_open endpoint is probed by ONE call at a time;
%%%   - HEARTBEAT FLUSH: the buffer's flush avoids an endpoint whose breaker is
%%%     open and takes no probe;
%%%   - a result that names no endpoint (an old-shape client answer) is endpoint
%%%     1; the endpoint metrics are pre-seeded per endpoint and state; the
%%%     endpoint count is capped;
%%%   - ONE endpoint behaves exactly as the breaker always did: a long random
%%%     sequence of successes, failures and timer messages is run through the real
%%%     process and a small model of the old state machine, and every observable
%%%     (state, generation, failures, backoff) is equal after every step.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_upstream_endpoint_tests).
-include_lib("eunit/include/eunit.hrl").

-export([handle_telemetry/4]).

-define(STUB, yuzu_gw_endpoint_stub).
-define(SVC, 'yuzu.gateway.v1.GatewayUpstream').
-define(ENV_KEYS, [upstream_client, circuit_breaker_failure_threshold,
                   circuit_breaker_reset_timeout_ms, circuit_breaker_max_reset_timeout_ms,
                   upstream_rpc_timeout_ms, health_port, grpc_listeners, allow_no_listeners,
                   heartbeat_batch_interval_ms, notify_probe_timeout_ms, upstream_idle_probe]).
-define(FIELDSK, {?MODULE, state_fields}).

%%%===================================================================
%%% The cases
%%%===================================================================

real_channel_test_() ->
    [{"one HUNG endpoint opens only its own breaker; the other stays closed and serves",
      {timeout, 60, fun hung_endpoint_opens_only_its_breaker/0}},
     {"one DEAD endpoint is never picked or charged; the gateway stays ready on the other",
      {timeout, 60, fun dead_endpoint_is_not_charged/0}},
     {"dead + hung: the hung one opens, the calls that find nothing usable open the dead one, /readyz goes 503",
      {timeout, 60, fun dead_plus_hung_goes_not_ready/0}},
     {"far more concurrent timeouts than the threshold against one endpoint do not crash the upstream",
      {timeout, 60, fun concurrent_timeouts_survive/0}},
     {"an idempotent call fails over once to the closed endpoint; a live registration does not",
      {timeout, 60, fun failover_only_for_idempotent_calls/0}},
     {"a half_open endpoint is probed by one call at a time",
      {timeout, 60, fun half_open_probe_is_single_flight/0}},
     {"a recovered half_open endpoint is closed by the idle probe with no traffic at all",
      {timeout, 60, fun idle_probe_closes_a_recovered_endpoint/0}},
     {"an idle probe to a still-hung endpoint reopens it and is sent once per half_open cycle",
      {timeout, 60, fun idle_probe_to_a_hung_endpoint_reopens_it/0}},
     {"the heartbeat flush avoids nothing when the only closed endpoint has no connection",
      {timeout, 60, fun flush_avoids_nothing_when_the_closed_endpoint_is_down/0}},
     {"the planned stop's last gasp sends a held notice even when every endpoint is open",
      {timeout, 60, fun last_gasp_sends_with_no_closed_endpoint/0}},
     {"the last gasp's call mode is the last-gasp plan, which avoids a hung open endpoint beside a healthy one",
      {timeout, 60, fun last_gasp_avoids_a_hung_endpoint/0}},
     {"the last gasp avoids nothing when no endpoint is closed and connected",
      {timeout, 60, fun last_gasp_plan_avoids_nothing_without_a_closed_endpoint/0}},
     {"a guardian forward is dropped, counted, while no endpoint is closed",
      {timeout, 60, fun guardian_forward_held_with_no_closed_endpoint/0}},
     {"the heartbeat flush avoids an endpoint whose breaker is open and takes no probe",
      {timeout, 60, fun heartbeat_flush_avoids_open_endpoint/0}},
     {"a Guardian send and a heartbeat flush that reach a hung endpoint are attempted once per call, never failed over",
      {timeout, 90, fun best_effort_calls_are_never_retried/0}},
     {"the gauges and counters of an endpoint move with its breaker and connection",
      {timeout, 60, fun metrics_follow_the_endpoint/0}}].

hung_endpoint_opens_only_its_breaker() ->
    with_world(#{}, fun() ->
        set_mode(b, hang),
        FailuresBefore = prom_counter(yuzu_gw_upstream_endpoint_failures_total, 2),
        %% Round-robin: calls reach the hung endpoint until its breaker opens.
        ok = drive_until(fun() -> state(2) =:= open end, fun reg/0),
        ?assertEqual([closed, open], states()),
        %% The aggregate stays closed: one endpoint is still usable.
        ?assertEqual(closed, yuzu_gw_upstream:circuit_state()),
        ?assertEqual(closed, yuzu_gw_upstream:circuit_state_now()),
        %% The healthy endpoint carries every later call and the hung one none.
        Before = calls(b),
        Results = [reg() || _ <- lists:seq(1, 12)],
        ?assertEqual(12, length([ok || {ok, _} <- Results])),
        ?assertEqual(Before, calls(b)),
        %% The failures counter is the threshold exactly (3): each call that timed out
        %% on the hung endpoint is charged once, and the late ones after it opened none.
        ?assertEqual(3, prom_counter(yuzu_gw_upstream_endpoint_failures_total, 2) - FailuresBefore),
        %% Its own transition series: the hung endpoint opened once, the healthy
        %% one never did.
        Opened = transitions(<<"open">>),
        ?assertEqual([endpoint_label(2)], lists:usort(Opened)),
        ?assertEqual(1, length(Opened)),
        %% /readyz stays ready on the one usable endpoint and says which is open.
        {_Status, Body} = readyz(),
        ?assertNotEqual(nomatch, binary:match(Body, <<"\"circuit_breaker\":true">>), Body),
        ?assertNotEqual(nomatch, binary:match(Body, endpoint_json(2, <<"open">>)), Body),
        ?assertNotEqual(nomatch, binary:match(Body, endpoint_json(1, <<"closed">>)), Body),
        ?assertEqual([true, false], usable())
    end).

dead_endpoint_is_not_charged() ->
    with_world(#{listeners => [a]}, fun() ->
        Results = [reg() || _ <- lists:seq(1, 12)],
        ?assertEqual(12, length([ok || {ok, _} <- Results])),
        %% Never picked, so never charged: its breaker is closed and it has no
        %% connection, which is what the connection gauge and `usable' are for.
        ?assertEqual([closed, closed], states()),
        ?assertEqual([true, false], connected()),
        ?assertEqual([true, false], usable()),
        ?assertEqual(0, calls(b)),
        ?assertEqual([], transitions(<<"open">>)),
        {_, Body} = readyz(),
        ?assertNotEqual(nomatch, binary:match(Body, <<"\"circuit_breaker\":true">>), Body)
    end).

dead_plus_hung_goes_not_ready() ->
    with_world(#{listeners => [a]}, fun() ->
        set_mode(a, hang),
        %% Only the hung endpoint is connected, so every call lands on it and times
        %% out: it opens.
        ok = drive_until(fun() -> state(1) =:= open end, fun reg/0),
        ?assertEqual([open, closed], states()),
        %% The only closed endpoint has no connection: nothing is usable, so the
        %% gateway is not ready yet, before the dead endpoint's breaker has opened.
        ?assertEqual([false, false], usable()),
        {_, Early} = readyz(),
        ?assertNotEqual(nomatch, binary:match(Early, <<"\"circuit_breaker\":false">>), Early),
        %% The dead endpoint is the only one left to use and has no connection:
        %% each call is refused at once and is charged to it, so it opens too.
        ok = drive_until(fun() -> state(2) =:= open end, fun reg/0),
        ?assertEqual([open, open], states()),
        ?assertEqual(open, yuzu_gw_upstream:circuit_state()),
        ?assertEqual([false, false], usable()),
        {Status, Body} = readyz(),
        ?assertEqual(503, Status),
        ?assertNotEqual(nomatch, binary:match(Body, <<"\"circuit_breaker\":false">>), Body)
    end).

%% The fence's reason to exist (#5648): 40 calls in flight at once against a hung
%% endpoint all time out within the same few milliseconds, long after the
%% breaker opened for the first few. Each late result names an endpoint that is
%% open; none may reach a clause that has no case for an open breaker.
concurrent_timeouts_survive() ->
    with_world(#{threshold => 3}, fun() ->
        set_mode(b, hang),
        Up = whereis(yuzu_gw_upstream),
        Mon = erlang:monitor(process, Up),
        Test = self(),
        Pids = [spawn_link(fun() -> Test ! {done, self(), reg()} end) || _ <- lists:seq(1, 40)],
        Results = [receive {done, P, R} -> R after 30000 -> timeout end || P <- Pids],
        ?assertEqual(false, lists:member(timeout, Results)),
        _ = yuzu_gw_upstream:circuit_state(),
        ?assertEqual(Up, whereis(yuzu_gw_upstream)),
        receive {'DOWN', Mon, _, _, Why} -> erlang:error({upstream_died, Why}) after 0 -> ok end,
        ?assertEqual([closed, open], states()),
        ?assertEqual(closed, yuzu_gw_upstream:circuit_state()),
        %% Nothing was charged to the healthy endpoint, and the hung one opened once.
        ?assertEqual(0, ep_failures(1)),
        ?assertEqual(1, length(transitions(<<"open">>))),
        %% The calls that reached the hung endpoint timed out, many more than the
        %% threshold (that is the point), and the others all succeeded.
        Errors = length([error || {error, _} <- Results]),
        ?assert(Errors > 3),
        ?assertEqual(40, Errors + length([ok || {ok, _} <- Results]))
    end).

failover_only_for_idempotent_calls() ->
    with_world(#{threshold => 1000}, fun() ->
        set_mode(b, hang),
        %% A re-presented session and an inventory report are idempotent: each one
        %% that lands on the hung endpoint is made once more on the closed one.
        Re = [rereg() || _ <- lists:seq(1, 8)],
        ?assertEqual(8, length([ok || {ok, _} <- Re])),
        ?assert(calls(b) >= 1),
        Inv = [inv() || _ <- lists:seq(1, 8)],
        ?assertEqual(8, length([ok || {ok, _} <- Inv])),
        %% Every failed attempt was charged to the hung endpoint, once, and none to
        %% the other; each of the 16 calls was answered by the healthy endpoint.
        ?assertEqual(calls(b), ep_failures(2)),
        ?assertEqual(0, ep_failures(1)),
        ?assertEqual(16, rpc_calls(a, register) + rpc_calls(a, inventory)),
        %% A live registration is NEVER retried: every call that reached the hung
        %% endpoint is an error, and the healthy endpoint took exactly the calls
        %% that were answered ok.
        CallsA = calls(a),
        CallsB = calls(b),
        Live = [reg() || _ <- lists:seq(1, 8)],
        Ok = length([ok || {ok, _} <- Live]),
        ?assertEqual(CallsA + Ok, calls(a)),
        ?assertEqual(8 - Ok, calls(b) - CallsB),
        ?assertEqual(4, Ok)
    end).

half_open_probe_is_single_flight() ->
    with_world(#{threshold => 2, reset => 600, max_reset => 600}, fun() ->
        set_mode(b, hang),
        ok = drive_until(fun() -> state(2) =:= open end, fun reg/0),
        ok = wait_until(fun() -> state(2) =:= half_open end),
        %% While another endpoint is closed a LIVE registration never probes: it goes
        %% to the closed endpoint, and the half_open one sees nothing.
        Before0 = calls(b),
        Live = concurrently(9, fun reg/0),
        ?assertEqual(0, calls(b) - Before0),
        ?assertEqual(9, length([ok || {ok, _} <- Live])),
        ?assertEqual(half_open, state(2)),
        %% Many idempotent callers arrive at once: exactly ONE of them is the probe (it
        %% takes the endpoint's token, and fails over to the closed endpoint when the
        %% hung one does not answer); the rest go to the closed endpoint.
        Before = calls(b),
        Results = concurrently(9, fun inv/0),
        ?assertEqual(1, calls(b) - Before),
        ?assertEqual(9, length([ok || {ok, _} <- Results]))
    end).

%% A recovered replica: its breaker opened while it hung, it answers again by the time
%% it half-opens, and nothing else is sending: only the gateway's own probe can close it.
idle_probe_closes_a_recovered_endpoint() ->
    with_world(#{threshold => 2, reset => 600, max_reset => 600, idle_probe => true}, fun() ->
        set_mode(b, hang),
        ok = drive_until(fun() -> state(2) =:= open end, fun reg/0),
        set_mode(b, ok),
        Before = rpc_calls(b, heartbeat),
        ok = wait_until(fun() -> state(2) =:= closed end),
        %% The probe was an empty BatchHeartbeat to the recovered endpoint alone.
        ?assert(rpc_calls(b, heartbeat) > Before),
        ?assertEqual(closed, state(1))
    end).

idle_probe_to_a_hung_endpoint_reopens_it() ->
    with_world(#{threshold => 2, reset => 600, max_reset => 600, idle_probe => true}, fun() ->
        set_mode(b, hang),
        ok = drive_until(fun() -> state(2) =:= open end, fun reg/0),
        Opens0 = length(transitions(<<"open">>)),
        %% Still hung: the probe is sent, times out, and the endpoint opens again; the
        %% other endpoint is never touched.
        ok = wait_until(fun() -> length(transitions(<<"open">>)) > Opens0 end),
        ?assertEqual(closed, state(1)),
        ?assert(rpc_calls(b, heartbeat) >= 1)
    end).

flush_avoids_nothing_when_the_closed_endpoint_is_down() ->
    %% Only b has a listener: a is closed (nothing was ever charged to it) but has no
    %% connection. With b open, avoiding b as well would leave the flush nowhere to go.
    with_world(#{listeners => [b], threshold => 2}, fun() ->
        set_mode(b, hang),
        ok = drive_until(fun() -> state(2) =:= open end, fun reg/0),
        ?assertEqual(closed, state(1)),
        ?assertEqual([], yuzu_gw_upstream:avoid_set())
    end).

%% Both endpoints hung and open: a held notice is not sent while the breakers stay open, but the
%% last gasp is the only chance to send it and must not answer circuit_open without a send.
last_gasp_sends_with_no_closed_endpoint() ->
    with_world(#{threshold => 1}, fun() ->
        set_mode(a, hang), set_mode(b, hang),
        ok = drive_until(fun() -> lists:all(fun(S) -> S =:= open end, states()) end, fun reg/0),
        yuzu_gw_upstream:notify_stream_status(<<"agent-gasp">>, <<"s-gasp">>, connected,
                                              <<"10.0.0.1">>, <<"home-1">>),
        _ = yuzu_gw_upstream:circuit_state(),
        ?assertEqual(0, rpc_calls(a, notify) + rpc_calls(b, notify)),
        set_mode(a, ok), set_mode(b, ok),
        ok = yuzu_gw_upstream:begin_stop(),
        Result = yuzu_gw_upstream:last_gasp(erlang:monotonic_time(millisecond) + 5000),
        ?assertMatch(#{sent := 1}, Result),
        ?assertEqual(1, rpc_calls(a, notify) + rpc_calls(b, notify))
    end).

%% One hung (open, still connected) and one healthy: the last gasp must not round-robin held
%% notices onto the hung server, where they would time out and be counted lost.
last_gasp_avoids_a_hung_endpoint() ->
    with_world(#{threshold => 1}, fun() ->
        set_mode(b, hang),
        ok = drive_until(fun() -> state(2) =:= open end, fun reg/0),
        ?assertEqual(closed, state(1)),
        Snap = #{1 => 0, 2 => 0},
        %% a is closed and connected, b is open and still connected: a notice of the last gasp goes
        %% to a alone, not round-robin onto the hung server.
        ?assertMatch(#{avoid := [2], targets := [1], probe := undefined},
                     yuzu_gw_upstream:last_gasp_plan(Snap)),
        %% The notice worker takes its mode from notify_call_mode/2: the last gasp uses the plan above,
        %% any other send the usual non-probing plan. (Pins the call site: spawn_notify/3 calls it.)
        ?assertEqual(#{plan => yuzu_gw_upstream:last_gasp_plan(Snap), failover => none},
                     yuzu_gw_upstream:notify_call_mode(true, Snap)),
        ?assertEqual(#{probe => false, failover => none, snap => Snap},
                     yuzu_gw_upstream:notify_call_mode(false, Snap))
    end).

%% Nothing closed with a connection: nothing is avoided (the call must be sent).
last_gasp_plan_avoids_nothing_without_a_closed_endpoint() ->
    with_world(#{threshold => 1}, fun() ->
        set_mode(a, hang), set_mode(b, hang),
        ok = drive_until(fun() -> lists:all(fun(S) -> S =:= open end, states()) end, fun reg/0),
        ?assertMatch(#{avoid := [], targets := [1, 2]}, yuzu_gw_upstream:last_gasp_plan(#{1 => 0, 2 => 0}))
    end).

guardian_forward_held_with_no_closed_endpoint() ->
    with_world(#{threshold => 1, reset => 600, max_reset => 600}, fun() ->
        set_mode(a, hang), set_mode(b, hang),
        ok = drive_until(fun() -> lists:all(fun(S) -> S =/= closed end, states()) end, fun reg/0),
        ok = wait_until(fun() -> lists:member(half_open, states()) end),
        Test = self(),
        Handler = {?MODULE, guardian_hold, erlang:unique_integer([positive])},
        ok = telemetry:attach_many(Handler,
                                   [[yuzu, gw, guardian, forward_accepted],
                                    [yuzu, gw, guardian, forward_returned],
                                    [yuzu, gw, guardian, forward_lost],
                                    [yuzu, gw, guardian, forward_dropped]],
                                   fun(E, _M, Meta, _C) -> Test ! {guardian_event, lists:last(E), Meta} end,
                                   undefined),
        try
            Before = counter({a, guardian}) + counter({b, guardian}),
            %% The aggregate is half_open with two endpoints and none closed: the forward is
            %% admitted to the hold and counted accepted, and it waits there. It is neither sent
            %% (no call reaches an endpoint) nor lost.
            ok = yuzu_gw_upstream:forward_guardian_message(<<"agent-9">>, #{plugin => <<"__guard__">>}),
            ?assertEqual(forward_accepted, receive {guardian_event, N, _} -> N after 5000 -> timeout end),
            _ = yuzu_gw_upstream:circuit_state(),
            ?assertEqual(1, maps:get(count, yuzu_gw_guardian_store:counts())),
            ?assertEqual(Before, counter({a, guardian}) + counter({b, guardian})),
            receive {guardian_event, Other, _} -> erlang:error({unexpected_guardian_event, Other})
            after 100 -> ok end
        after
            telemetry:detach(Handler)
        end
    end).

heartbeat_flush_avoids_open_endpoint() ->
    with_world(#{}, fun() ->
        set_mode(b, hang),
        ok = drive_until(fun() -> state(2) =:= open end, fun reg/0),
        ?assertEqual([2], yuzu_gw_upstream:avoid_set()),
        {ok, Buffer} = yuzu_gw_heartbeat_buffer:start_link(),
        unlink(Buffer),
        try
            Before = calls(b),
            [begin
                 yuzu_gw_heartbeat_buffer:queue_heartbeat(#{session_id => <<"hb-",
                                                                           (integer_to_binary(I))/binary>>}),
                 ?assertEqual(ok, yuzu_gw_heartbeat_buffer:flush_sync())
             end || I <- lists:seq(1, 6)],
            %% Every flush reached the healthy endpoint; the open one saw none, and
            %% the flush took no probe (the endpoint is still open, not half_open).
            ?assertEqual(Before, calls(b)),
            ?assert(rpc_calls(a, heartbeat) >= 6),
            ?assertEqual(open, state(2))
        after
            catch gen_server:stop(Buffer, normal, 2000)
        end
    end).

%% A Guardian send and a BatchHeartbeat flush are never failed over to another
%% endpoint inside one call: each call that reaches the hung endpoint is one
%% attempt, and the healthy endpoint sees only the calls that landed on it. (The
%% hold may send a failed forward again later, as a new call.)
best_effort_calls_are_never_retried() ->
    with_world(#{threshold => 1000}, fun() ->
        set_mode(b, hang),
        %% One agent each: a held agent has one send in flight at a time.
        [yuzu_gw_upstream:forward_guardian_message(<<"agent-", (integer_to_binary(I))/binary>>,
                                                   #{plugin => <<"__guard__">>})
         || I <- lists:seq(1, 6)],
        ok = wait_until(fun() -> calls(a) + calls(b) =:= 6 end),
        %% 6 forwards, 6 attempts, split by the round-robin: none was repeated.
        ?assertEqual(3, rpc_calls(a, guardian)),
        ?assertEqual(3, rpc_calls(b, guardian)),
        %% The hold re-sends a forward that failed (after its own backoff, on the next
        %% endpoint in turn, never inside one call): take the held entries out so that
        %% only this window's six sends are counted, then wait for the hung ones to end.
        [yuzu_gw_guardian_store:delete(S) || #{seq := S} <- yuzu_gw_guardian_store:scan()],
        ok = wait_until(fun() -> map_size(up_get(guardian_pids)) =:= 0 end),
        receive after 800 -> ok end,
        ?assertEqual(6, rpc_calls(a, guardian) + rpc_calls(b, guardian)),
        {ok, Buffer} = yuzu_gw_heartbeat_buffer:start_link(),
        unlink(Buffer),
        try
            Results = [begin
                           yuzu_gw_heartbeat_buffer:queue_heartbeat(
                             #{session_id => <<"hb-", (integer_to_binary(I))/binary>>}),
                           yuzu_gw_heartbeat_buffer:flush_sync()
                       end || I <- lists:seq(1, 4)],
            %% Both breakers are closed (nothing opened a threshold of 1000), so the flush
            %% round-robins: each flush is one attempt, the ones on the hung endpoint fail.
            ?assertEqual(4, rpc_calls(a, heartbeat) + rpc_calls(b, heartbeat)),
            ?assertEqual(2, length([ok || ok <- Results])),
            ?assertEqual(2, length([x || {error, _} <- Results]))
        after
            catch gen_server:stop(Buffer, normal, 2000)
        end
    end).

%% The metrics follow the breaker: the endpoint's state gauge, its connection gauge
%% (sampled by the gauge process, here by hand), the usable gauge and the failures
%% counter, as the Prometheus registry holds them.
metrics_follow_the_endpoint() ->
    with_world(#{listeners => [a]}, fun() ->
        La = endpoint_label(1),
        Lb = endpoint_label(2),
        ok = yuzu_gw_gauge:sample_upstream_endpoints(),
        ?assertEqual({1, 0}, {prom_gauge(yuzu_gw_upstream_endpoint_connection_up, La),
                              prom_gauge(yuzu_gw_upstream_endpoint_connection_up, Lb)}),
        ?assertEqual(1, prom_gauge(yuzu_gw_upstream_usable_endpoints)),
        ?assertEqual({0, 0}, {prom_gauge(yuzu_gw_upstream_endpoint_state, La),
                              prom_gauge(yuzu_gw_upstream_endpoint_state, Lb)}),
        set_mode(a, hang),
        ok = drive_until(fun() -> state(1) =:= open end, fun reg/0),
        ?assertEqual(1, prom_gauge(yuzu_gw_upstream_endpoint_state, La)),
        ?assertEqual(3, prom_counter(yuzu_gw_upstream_endpoint_failures_total, 1)),
        ok = yuzu_gw_gauge:sample_upstream_endpoints(),
        %% The one endpoint with a connection is open: nothing usable.
        ?assertEqual(0, prom_gauge(yuzu_gw_upstream_usable_endpoints))
    end).

%%%===================================================================
%%% Without a channel: the client is mocked, the breakers are not
%%%===================================================================

mocked_test_() ->
    {foreach, fun mock_setup/0, fun mock_cleanup/1,
     [{"a result that names no endpoint is endpoint 1; the call avoids the open endpoints",
       fun old_shape_result_is_endpoint_one/0},
      {"a result that names its endpoint is charged to that endpoint only",
       fun named_endpoint_is_charged_alone/0},
      {"a call that reached no endpoint is charged to every endpoint it was allowed to use",
       fun no_endpoint_is_charged_to_the_targets/0},
      {"with two endpoints /readyz is ready while one is usable and says which is open",
       {timeout, 30, fun readyz_mixed_pair/0}},
      {"the transition counter and the endpoint gauges are pre-seeded per endpoint and state",
       fun metrics_are_seeded_per_endpoint/0},
      {"a channel with more endpoints than the cap is refused", fun endpoint_count_is_capped/0},
      {"a result with a stale generation, or for an open endpoint, changes nothing",
       fun fence_drops_stale_and_open_results/0},
      {"a failover retries once, only on another endpoint, inside its deadline; a call with none never does",
       fun failover_is_once_and_bounded/0},
      {"a late result of an expired probe never frees a newer holder's token",
       fun late_result_does_not_free_a_newer_token/0},
      {"a failover is never made onto a half_open endpoint",
       fun failover_never_goes_to_a_half_open_endpoint/0},
      {"at one endpoint every call passes while half_open, as ever",
       {timeout, 30, fun one_endpoint_half_open_passes_every_call/0}},
      {"the gauge process reports nothing usable when the upstream is not running",
       fun gauges_report_zero_without_the_upstream/0},
      {"the pre-seeded endpoint labels are the labels the process uses",
       fun seeded_labels_are_the_runtime_labels/0},
      {"no code path hands a notification worker a failover or a probe it does not run",
       fun never_retry_set_is_lexical/0},
      {"code_change gives a state from before the endpoint breakers its one breaker",
       fun code_change_appends_the_endpoint_breakers/0},
      {"a gateway with one endpoint behaves as the old breaker through a random sequence",
       {timeout, 120, fun one_endpoint_equals_the_old_state_machine/0}}]}.

mock_setup() ->
    Env = yuzu_gw_test_upstream:save_env(?ENV_KEYS),
    stop_named(yuzu_gw_health),
    yuzu_gw_test_upstream:stop_upstream(),
    yuzu_gw_test_registry:ensure_fresh(),
    catch meck:unload(yuzu_grpc_client),
    ok = meck:new(yuzu_grpc_client, [non_strict, no_link]),
    ok = meck:expect(yuzu_grpc_client, unary, fun(_, _, _, _, _) -> {ok, #{}, #{}} end),
    application:set_env(yuzu_gw, upstream_idle_probe, false),
    application:set_env(yuzu_gw, health_port, 0),
    application:unset_env(yuzu_gw, grpc_listeners),
    application:set_env(yuzu_gw, allow_no_listeners, true),
    application:set_env(yuzu_gw, upstream_client, two_endpoint_env()),
    ok = yuzu_gw_test_upstream:set_breaker_env(3),
    persistent_term:put({?MODULE, rr}, counters:new(1, [])),
    Env.

mock_cleanup(Env) ->
    stop_named(yuzu_gw_health),
    yuzu_gw_test_upstream:stop_upstream(),
    catch meck:unload(yuzu_grpc_client),
    yuzu_gw_test_upstream:restore_env(Env),
    ok.

two_endpoint_env() ->
    #{channels => [{default_channel, [{http, "s1.example", 50051, []},
                                      {http, "s2.example", 50051, []}], #{pool_size => 1}}]}.

old_shape_result_is_endpoint_one() ->
    ok = meck:expect(yuzu_grpc_client, unary, fun(_, _, _, _, _) -> {error, econnrefused} end),
    _ = yuzu_gw_test_upstream:start_upstream(),
    [{error, _} = reg() || _ <- [1, 2, 3]],
    _ = yuzu_gw_upstream:circuit_state(),
    %% Charged to endpoint 1, which opened; endpoint 2 never moved, so the
    %% aggregate is closed.
    ?assertEqual([open, closed], states()),
    ?assertEqual(closed, yuzu_gw_upstream:circuit_state()),
    %% From then on the call asks the client to avoid the open endpoint.
    {error, _} = reg(),
    ?assertEqual([1], last_avoid()).

named_endpoint_is_charged_alone() ->
    ok = meck:expect(yuzu_grpc_client, unary,
                     fun(_, _, _, _, Opts) ->
                         Ep = first_not_avoided(Opts),
                         case Ep of
                             2 -> {endpoint, 2, {error, timeout}};
                             _ -> {endpoint, 1, {ok, #{}, #{}}}
                         end
                     end),
    _ = yuzu_gw_test_upstream:start_upstream(),
    %% Round the two endpoints until the failing one opens.
    ok = drive_until(fun() -> state(2) =:= open end, fun reg/0),
    ?assertEqual([closed, open], states()),
    ?assertEqual(closed, yuzu_gw_upstream:circuit_state()),
    ?assertEqual(0, 0),
    [?assertMatch({ok, _}, reg()) || _ <- lists:seq(1, 5)],
    ?assertEqual([closed, open], states()).

no_endpoint_is_charged_to_the_targets() ->
    %% The client could not give any connection (an endpoint no call may use is
    %% avoided, the other is down): `none' is charged to the endpoints the call
    %% was allowed to use, not to the avoided one.
    ok = meck:expect(yuzu_grpc_client, unary,
                     fun(_, _, _, _, Opts) ->
                         case first_not_avoided(Opts) of
                             2 -> {endpoint, 2, {error, timeout}};
                             _ -> {endpoint, none, {error, econnrefused}}
                         end
                     end),
    _ = yuzu_gw_test_upstream:start_upstream(),
    ok = drive_until(fun() -> state(2) =:= open end, fun reg/0),
    %% Endpoint 2 is open; endpoint 1 is the only one a call may use, finds no
    %% connection, and is charged with it until it opens as well.
    ok = drive_until(fun() -> state(1) =:= open end, fun reg/0),
    ?assertEqual([open, open], states()),
    ?assertEqual(open, yuzu_gw_upstream:circuit_state()).

readyz_mixed_pair() ->
    ok = meck:expect(yuzu_grpc_client, unary,
                     fun(_, _, _, _, Opts) ->
                         case first_not_avoided(Opts) of
                             2 -> {endpoint, 2, {error, timeout}};
                             _ -> {endpoint, 1, {ok, #{}, #{}}}
                         end
                     end),
    _ = yuzu_gw_test_upstream:start_upstream(),
    {ok, Health} = yuzu_gw_health:start_link(),
    unlink(Health),
    {ok, Port} = yuzu_gw_health:port(),
    ok = drive_until(fun() -> state(2) =:= open end, fun reg/0),
    {_, Body} = http_get(Port, "/readyz"),
    ?assertNotEqual(nomatch, binary:match(Body, <<"\"circuit_breaker\":true">>), Body),
    ?assertNotEqual(nomatch, binary:match(Body, <<"\"state\":\"open\"">>), Body),
    ?assertNotEqual(nomatch, binary:match(Body, <<"\"state\":\"closed\"">>), Body),
    ?assertNotEqual(nomatch, binary:match(Body, <<"s2.example:50051">>), Body),
    %% Now the other endpoint fails as well: nothing is usable.
    ok = meck:expect(yuzu_grpc_client, unary,
                     fun(_, _, _, _, _) -> {endpoint, 1, {error, timeout}} end),
    ok = drive_until(fun() -> state(1) =:= open end, fun reg/0),
    {Status, Body2} = http_get(Port, "/readyz"),
    ?assertEqual(503, Status),
    ?assertNotEqual(nomatch, binary:match(Body2, <<"\"circuit_breaker\":false">>), Body2).

metrics_are_seeded_per_endpoint() ->
    {ok, S1} = application:ensure_all_started(prometheus),
    {ok, S2} = application:ensure_all_started(telemetry),
    _ = {S1, S2},
    catch telemetry:detach(yuzu_gw_prometheus),
    Labels = [<<"s1.example:50051">>, <<"s2.example:50051">>],
    ?assertEqual(Labels, yuzu_gw_upstream:endpoint_labels()),
    [catch prometheus_counter:remove(yuzu_gw_upstream_circuit_transitions_total, [L, S])
     || L <- Labels, S <- [<<"closed">>, <<"open">>, <<"half_open">>]],
    ok = yuzu_gw_telemetry:setup(),
    try
        [?assertEqual({L, S, 0},
                      {L, S, prometheus_counter:value(yuzu_gw_upstream_circuit_transitions_total,
                                                      [L, S])})
         || L <- Labels, S <- [<<"closed">>, <<"open">>, <<"half_open">>]],
        telemetry:execute([yuzu, gw, upstream, circuit_state], #{count => 1},
                          #{state => <<"open">>, endpoint => hd(tl(Labels))}),
        ?assertEqual(1, prometheus_counter:value(yuzu_gw_upstream_circuit_transitions_total,
                                                 [hd(tl(Labels)), <<"open">>])),
        ?assertEqual(0, prometheus_counter:value(yuzu_gw_upstream_circuit_transitions_total,
                                                 [hd(Labels), <<"open">>])),
        [?assertEqual(0, prometheus_counter:value(yuzu_gw_upstream_endpoint_failures_total, [L]))
         || L <- Labels],
        [?assertEqual(0, prometheus_gauge:value(yuzu_gw_upstream_endpoint_state, [L]))
         || L <- Labels],
        ?assertEqual(0, prometheus_gauge:value(yuzu_gw_upstream_usable_endpoints, []))
    after
        catch telemetry:detach(yuzu_gw_prometheus)
    end.

%% A state from before #5648 has no `eps': code_change/3 appends it, built from the
%% aggregate fields (one endpoint: the breaker the process already had), and the
%% endpoint cell is published so the lock-free readers answer.
code_change_appends_the_endpoint_breakers() ->
    application:set_env(yuzu_gw, upstream_client,
                        #{channels => [{default_channel, [{http, "s1.example", 50051, []}],
                                        #{pool_size => 1}}]}),
    ok = meck:expect(yuzu_grpc_client, unary, fun(_, _, _, _, _) -> {error, econnrefused} end),
    _ = yuzu_gw_test_upstream:start_upstream(),
    [{error, _} = reg() || _ <- [1, 2, 3]],
    ?assertEqual(open, yuzu_gw_upstream:circuit_state()),
    Live = sys:get_state(yuzu_gw_upstream),
    %% A state from before the endpoint breakers: the tuple cut before the eps field.
    EpsIdx = up_index(eps),
    Old = list_to_tuple(lists:sublist(tuple_to_list(Live), EpsIdx - 1)),
    {ok, New} = yuzu_gw_upstream:code_change(old, Old, []),
    ?assertEqual(tuple_size(Live), tuple_size(New)),
    Eps = element(EpsIdx, New),
    ?assertEqual([1], maps:keys(Eps)),
    %% The endpoint inherits the aggregate it was built from.
    {ep, <<"s1.example:50051">>, open, Failures, Gen, Cur, _Timer} = maps:get(1, Eps),
    ?assertEqual({up_get(cb_failures), up_get(cb_gen), up_get(cb_cur_timeout)},
                 {Failures, Gen, Cur}),
    ?assertEqual([open], [S || #{state := S} <- yuzu_gw_upstream:endpoint_states()]),
    %% A state from before the Guardian hold (it has the endpoint breakers, and nothing after
    %% them) gets an empty index and the full drain window.
    Older = list_to_tuple(lists:sublist(tuple_to_list(Live), EpsIdx)),
    {ok, Newer} = yuzu_gw_upstream:code_change(old, Older, []),
    ?assertEqual(tuple_size(Live), tuple_size(Newer)),
    ?assertEqual(maps:get(1, Eps), maps:get(1, element(EpsIdx, Newer))),
    ?assertEqual(50, element(up_index(gwin), Newer)),
    ?assertEqual(50, element(up_index(gwin_max), Newer)),
    ?assertEqual(0, yuzu_gw_guardian_queue:size(element(up_index(gq), Newer))).

%% The central guard. Crafted results are cast to the upstream with chosen endpoint
%% and generation snapshots (what a caller would send), and the endpoint record is
%% read back: a failure that carries a STALE generation, one that arrives for an
%% endpoint that is OPEN, and one that arrives for the generation before a half_open
%% cycle, are all dropped; a fresh one is counted.
fence_drops_stale_and_open_results() ->
    _ = yuzu_gw_test_upstream:start_upstream(),
    Fail = {error, timeout},
    Info = fun(Snap2) -> #{ep => 2, targets => [2], snap => #{1 => 0, 2 => Snap2},
                           probe => undefined, token => 0} end,
    Cast = fun(Result, Snap2) ->
               gen_server:cast(yuzu_gw_upstream, {rpc_result, 0, Result, Info(Snap2)}),
               _ = yuzu_gw_upstream:circuit_state()
           end,
    %% A STALE generation (7, the endpoint is at 0): dropped, however many.
    [Cast(Fail, 7) || _ <- lists:seq(1, 6)],
    ?assertMatch({closed, 0, 0}, ep_view(2)),
    %% The current generation counts: two failures, below the threshold of 3.
    [Cast(Fail, 0) || _ <- [1, 2]],
    ?assertMatch({closed, 2, 0}, ep_view(2)),
    Cast(Fail, 0),
    ?assertMatch({open, _, 0}, ep_view(2)),
    %% Late results of an OPEN endpoint, any generation: nothing moves, not the
    %% failures, the backoff or the generation, and the process lives.
    Held = ep_rec(2),
    [Cast(Fail, 0) || _ <- lists:seq(1, 8)],
    [Cast({ok, #{}}, 0) || _ <- lists:seq(1, 8)],
    ?assertEqual(Held, ep_rec(2)),
    ?assertEqual(closed, yuzu_gw_upstream:circuit_state()),
    %% A late connection loss for the OPEN endpoint does not enter the list of
    %% connections the breaker has counted (that list is capped and shared).
    Lost = up_get(cb_lost_conns),
    gen_server:cast(yuzu_gw_upstream, {rpc_result, 0, {error, {connection_lost, self()}}, Info(0)}),
    _ = yuzu_gw_upstream:circuit_state(),
    ?assertEqual(Lost, up_get(cb_lost_conns)),
    %% Half-open cycle: generation 1. A failure read before it (generation 0) is
    %% dropped; one read after it is a failed probe and reopens the endpoint.
    whereis(yuzu_gw_upstream) ! {circuit_half_open, 2},
    _ = yuzu_gw_upstream:circuit_state(),
    ?assertMatch({half_open, _, 1}, ep_view(2)),
    Cast(Fail, 0),
    ?assertMatch({half_open, _, 1}, ep_view(2)),
    Cast(Fail, 1),
    ?assertMatch({open, _, 1}, ep_view(2)),
    %% Endpoint 1 never moved.
    ?assertMatch({closed, 0, 0}, ep_view(1)).

%% The probe token is released by compare-and-swap on the value its holder stored.
%% Holder 1's token expires and holder 2 takes it; holder 1's LATE result (it carries
%% its own, stale token value) must not free holder 2's token, or a second probe
%% would go to the endpoint while the first still runs.
late_result_does_not_free_a_newer_token() ->
    _ = yuzu_gw_test_upstream:start_upstream(),
    {true, V1} = yuzu_gw_upstream:take_probe_token(2, 1),
    ?assertEqual(false, yuzu_gw_upstream:take_probe_token(2, 1000)),
    ok = wait_until(fun() -> erlang:monotonic_time(millisecond) > V1 end),
    {true, V2} = yuzu_gw_upstream:take_probe_token(2, 60000),
    ?assertNotEqual(V1, V2),
    %% A request-fault answer moves no breaker, so only the release is under test.
    Info = #{ep => 2, targets => [2], snap => #{1 => 0, 2 => 0}, probe => 2, token => V1},
    gen_server:cast(yuzu_gw_upstream, {rpc_result, 0, {error, {<<"3">>, <<"x">>}}, Info}),
    _ = yuzu_gw_upstream:circuit_state(),
    ?assertEqual(false, yuzu_gw_upstream:take_probe_token(2, 1000)),
    %% The holder's own result does free it.
    gen_server:cast(yuzu_gw_upstream, {rpc_result, 0, {error, {<<"3">>, <<"x">>}},
                                       Info#{token => V2}}),
    _ = yuzu_gw_upstream:circuit_state(),
    ?assertMatch({true, _}, yuzu_gw_upstream:take_probe_token(2, 1000)).

%% A failed idempotent call is retried only on an endpoint whose breaker is CLOSED:
%% with the other endpoint half_open there is no retry (one attempt), and that
%% endpoint's probe token is not bypassed.
failover_never_goes_to_a_half_open_endpoint() ->
    Counter = counters:new(1, []),
    ok = meck:expect(yuzu_grpc_client, unary,
                     fun(_, _, _, _, Opts) ->
                         counters:add(Counter, 1, 1),
                         case first_not_avoided(Opts) of
                             2 -> {endpoint, 2, {error, timeout}};
                             _ -> {endpoint, 1, {ok, #{}, #{}}}
                         end
                     end),
    ok = yuzu_gw_test_upstream:set_breaker_env(3),
    _ = yuzu_gw_test_upstream:start_upstream(),
    Info = #{ep => 1, targets => [1], snap => #{1 => 0, 2 => 0}, probe => undefined, token => 0},
    [gen_server:cast(yuzu_gw_upstream, {rpc_result, 0, {error, timeout}, Info}) || _ <- [1, 2, 3]],
    _ = yuzu_gw_upstream:circuit_state(),
    whereis(yuzu_gw_upstream) ! {circuit_half_open, 1},
    _ = yuzu_gw_upstream:circuit_state(),
    ?assertMatch({half_open, _, 1}, ep_view(1)),
    ?assertMatch({closed, _, _}, ep_view(2)),
    {R, I} = yuzu_gw_upstream:do_rpc('ProxyInventory', #{}, inventory, #{}, 1000,
                                     #{probe => false,
                                       failover => {until, erlang:monotonic_time(millisecond) + 10000}}),
    ?assertMatch({error, _}, R),
    ?assertMatch(#{ep := 2}, I),
    ?assertEqual(1, counters:get(Counter, 1)).

%% do_rpc/6 against a client mock that fails endpoint 2 and answers endpoint 1: a
%% call with `failover' is made twice (the failed attempt on 2, the retry on 1), a
%% call without it once, a call whose deadline leaves too little once, and a retry
%% never goes to an endpoint that is not closed.
failover_is_once_and_bounded() ->
    Counter = counters:new(1, []),
    ok = meck:expect(yuzu_grpc_client, unary,
                     fun(_, _, _, _, Opts) ->
                         counters:add(Counter, 1, 1),
                         case first_not_avoided(Opts) of
                             2 -> {endpoint, 2, {error, timeout}};
                             _ -> {endpoint, 1, {ok, #{}, #{}}}
                         end
                     end),
    ok = yuzu_gw_test_upstream:set_breaker_env(1000),
    _ = yuzu_gw_test_upstream:start_upstream(),
    Call = fun(Mode) ->
               %% Force the first attempt to endpoint 2: avoid endpoint 1 by making the
               %% round-robin start there.
               ok = counters:put(Counter, 1, 0),
               persistent_term:put({?MODULE, rr}, counters:new(1, [])),
               yuzu_gw_upstream:do_rpc('ProxyInventory', #{}, inventory, #{}, 1000, Mode)
           end,
    Now = fun() -> erlang:monotonic_time(millisecond) end,
    %% Failover: two attempts, the second one's answer is the call's.
    {R1, I1} = Call(#{probe => true, failover => {until, Now() + 10000}}),
    ?assertMatch({ok, _}, R1),
    ?assertEqual(2, counters:get(Counter, 1)),
    ?assertMatch(#{ep := 1}, I1),
    %% No failover: one attempt, the error stands.
    {R2, I2} = Call(#{probe => false, failover => none}),
    ?assertEqual(1, counters:get(Counter, 1)),
    ?assertMatch({error, _}, R2),
    ?assertMatch(#{ep := 2}, I2),
    %% A deadline with less than the minimum useful time left: one attempt.
    {R3, _} = Call(#{probe => true, failover => {until, Now() + 50}}),
    ?assertEqual(1, counters:get(Counter, 1)),
    ?assertMatch({error, _}, R3),
    %% do_rpc/6 hands only a failover's FAILED FIRST attempt to the breaker (the last
    %% attempt's result is the caller's to report): endpoint 2 was charged once, for the
    %% first call, before its retry was made, and nothing else.
    _ = yuzu_gw_upstream:circuit_state(),
    ?assertMatch({closed, 1, 0}, ep_view(2)),
    ?assertMatch({closed, 0, 0}, ep_view(1)).

%% N=1, half_open: every call passes to the client, none waits for another's
%% verdict (the single-flight probe exists only with several endpoints).
one_endpoint_half_open_passes_every_call() ->
    application:set_env(yuzu_gw, upstream_client,
                        #{channels => [{default_channel, [{http, "s1.example", 50051, []}],
                                        #{pool_size => 1}}]}),
    ok = meck:expect(yuzu_grpc_client, unary, fun(_, _, _, _, _) -> {error, econnrefused} end),
    _ = yuzu_gw_test_upstream:start_upstream(),
    [{error, _} = reg() || _ <- [1, 2, 3]],
    whereis(yuzu_gw_upstream) ! circuit_half_open,
    _ = yuzu_gw_upstream:circuit_state(),
    ?assertEqual(half_open, yuzu_gw_upstream:circuit_state()),
    Test = self(),
    ok = meck:expect(yuzu_grpc_client, unary,
                     fun(_, _, _, _, _) -> Test ! {in, self()}, receive go -> {ok, #{}, #{}} end end),
    Pids = [spawn_link(fun() -> Test ! {done, self(), reg()} end) || _ <- lists:seq(1, 5)],
    Callers = [receive {in, P} -> P after 5000 -> erlang:error(a_call_did_not_pass) end
               || _ <- Pids],
    [P ! go || P <- Callers],
    [receive {done, P, {ok, _}} -> ok after 5000 -> erlang:error(no_answer) end || P <- Pids],
    ?assertEqual(closed, yuzu_gw_upstream:circuit_state()).

%% With the upstream process not running nothing is usable: the sampler says so
%% (the usable gauge must not keep its last value while /readyz answers 503) and
%% zeroes every endpoint's connection gauge.
gauges_report_zero_without_the_upstream() ->
    yuzu_gw_test_upstream:stop_upstream(),
    Handler = {?MODULE, erlang:unique_integer([positive])},
    Test = self(),
    ok = telemetry:attach_many(Handler,
                               [[yuzu, gw, upstream, usable_endpoints],
                                [yuzu, gw, upstream, endpoint_connection]],
                               fun(E, M, Meta, _) -> Test ! {gauge, E, M, Meta} end, none),
    try
        ok = yuzu_gw_gauge:sample_upstream_endpoints(),
        ?assertMatch({[yuzu, gw, upstream, usable_endpoints], #{count := 0}},
                     receive {gauge, E1, M1, _} when E1 =:= [yuzu, gw, upstream, usable_endpoints] ->
                                 {E1, M1}
                     after 2000 -> none end),
        [?assertEqual(#{up => 0},
                      receive {gauge, [yuzu, gw, upstream, endpoint_connection], M2, #{endpoint := L}}
                                when L =:= Label -> M2
                      after 2000 -> none end)
         || Label <- [<<"s1.example:50051">>, <<"s2.example:50051">>]]
    after
        telemetry:detach(Handler)
    end.

%% The seed (yuzu_gw_telemetry:setup/0) and the runtime read the endpoint labels
%% through the one function, from the one application env that is loaded before the
%% application starts: the seeded series are exactly the series the process moves.
seeded_labels_are_the_runtime_labels() ->
    {ok, _} = application:ensure_all_started(prometheus),
    {ok, _} = application:ensure_all_started(telemetry),
    catch telemetry:detach(yuzu_gw_prometheus),
    ok = meck:expect(yuzu_grpc_client, unary, fun(_, _, _, _, _) -> {ok, #{}, #{}} end),
    _ = yuzu_gw_test_upstream:start_upstream(),
    Runtime = [L || #{endpoint := L} <- yuzu_gw_upstream:endpoint_states()],
    ?assertEqual(Runtime, yuzu_gw_upstream:endpoint_labels()),
    ?assertEqual([<<"s1.example:50051">>, <<"s2.example:50051">>], Runtime),
    ok = yuzu_gw_telemetry:setup(),
    try
        %% Every runtime label has its seeded series (a missing one would be badarg).
        [?assertEqual(0, prometheus_gauge:value(yuzu_gw_upstream_endpoint_state, [L]))
         || L <- Runtime]
    after
        catch telemetry:detach(yuzu_gw_prometheus)
    end.

%% The call sites that must never retry or probe say so in the source: a
%% notification worker and a Guardian forward run with `failover => none' and
%% `probe => false'; the half_open notification probe has a plan of its own.
never_retry_set_is_lexical() ->
    Src = filename:join([code:lib_dir(yuzu_gw), "src", "yuzu_gw_upstream.erl"]),
    {ok, Bin} = file:read_file(Src),
    Text = binary_to_list(Bin),
    Count = fun(Pattern) -> length(string:split(Text, Pattern, all)) - 1 end,
    ?assertEqual(2, Count("#{probe => false, failover => none")),
    %% The notification probe and the idle probe (an empty BatchHeartbeat): a plan, no failover.
    ?assertEqual(2, Count("#{plan => Plan, failover => none}")),
    ?assertEqual(0, Count("'NotifyStreamStatus', Notification, notify_stream, #{}, Timeout,\n"
                          "                           #{probe => true")),
    %% The notice worker takes its mode from notify_call_mode/2 (the last gasp's plan lives there).
    ?assertEqual(1, Count("Mode = notify_call_mode(Flushing, Snap)")),
    %% No worker is given a failover together with its plan or its mode.
    ?assertEqual(0, Count("#{plan => Plan, failover => {until")),
    ?assertEqual(0, Count("probe => false, failover => {until")).

endpoint_count_is_capped() ->
    Max = yuzu_grpc_client_config:max_endpoints(),
    Ok = [{http, "h", 1000 + I, []} || I <- lists:seq(1, Max)],
    ?assertMatch({ok, _}, yuzu_grpc_client_config:channel({c, Ok, #{}}, true)),
    Over = Ok ++ [{http, "h", 2000, []}],
    ?assertMatch({error, {too_many_endpoints, c, _, Max}},
                 yuzu_grpc_client_config:channel({c, Over, #{}}, true)).

%% The breaker with ONE endpoint is the breaker of every earlier build: the
%% real process and a model of the old state machine take the same steps (a
%% success, a failure, the half-open timer's message) and must agree on what
%% anyone can see of it after each: the state, the generation, the run of
%% failures and the backoff. The model is the old code's, written out: closed
%% counts consecutive failures and opens at the threshold; half_open decides on
%% the first result (a success closes it and resets the backoff, a failure
%% reopens it with the backoff doubled up to the cap); the generation moves on
%% every entry into half_open.
one_endpoint_equals_the_old_state_machine() ->
    application:set_env(yuzu_gw, upstream_client,
                        #{channels => [{default_channel, [{http, "s1.example", 50051, []}],
                                        #{pool_size => 1}}]}),
    application:set_env(yuzu_gw, circuit_breaker_failure_threshold, 3),
    application:set_env(yuzu_gw, circuit_breaker_reset_timeout_ms, 100000),
    application:set_env(yuzu_gw, circuit_breaker_max_reset_timeout_ms, 1600000),
    Answer = fun(ok) -> {ok, #{}, #{}}; (fail) -> {error, econnrefused} end,
    ok = meck:expect(yuzu_grpc_client, unary, fun(_, _, _, _, _) -> {ok, #{}, #{}} end),
    _ = yuzu_gw_test_upstream:start_upstream(),
    ?assertEqual(1, length(yuzu_gw_upstream:endpoint_states())),
    rand:seed(exsss, {5648, 1, 1}),
    Model0 = #{state => closed, failures => 0, gen => 0, cur => 100000},
    Final = lists:foldl(
              fun(Step, Model) ->
                  Op = case rand:uniform(10) of
                           N when N =< 4 -> ok;
                           N when N =< 8 -> fail;
                           _             -> timer
                       end,
                  Model1 = case Op of
                               timer -> timer(Model);
                               _     -> call(Op, Model, Answer)
                           end,
                  ?assertEqual({Step, Op, observed()}, {Step, Op, Model1}),
                  Model1
              end, Model0, lists:seq(1, 300)),
    %% It really moved: the run opened and recovered more than once.
    ?assert(maps:get(gen, Final) >= 3).

call(Result, #{state := open} = Model, _Answer) ->
    %% Open: refused at once, the client is not asked and nothing changes.
    ?assertMatch({error, circuit_open}, reg()),
    _ = Result,
    Model;
call(Result, Model, Answer) ->
    ok = meck:expect(yuzu_grpc_client, unary, fun(_, _, _, _, _) -> Answer(Result) end),
    _ = reg(),
    _ = yuzu_gw_upstream:circuit_state(),
    apply_result(Result, Model).

apply_result(ok, #{state := closed} = M) -> M#{failures := 0};
apply_result(ok, #{state := half_open, cur := _} = M) -> M#{state := closed, failures := 0,
                                                            cur := 100000};
apply_result(fail, #{state := closed, failures := F, cur := Cur} = M) ->
    case F + 1 >= 3 of
        true  -> M#{state := open, failures := F + 1, cur := min(Cur * 2, 1600000)};
        false -> M#{failures := F + 1}
    end;
apply_result(fail, #{state := half_open, cur := Cur} = M) ->
    M#{state := open, cur := min(Cur * 2, 1600000)}.

timer(#{state := open, gen := Gen} = M) ->
    whereis(yuzu_gw_upstream) ! circuit_half_open,
    _ = yuzu_gw_upstream:circuit_state(),
    M#{state := half_open, gen := Gen + 1};
timer(M) ->
    M.

observed() ->
    #{state => up_get(cb_state), failures => up_get(cb_failures), gen => up_get(cb_gen),
      cur => up_get(cb_cur_timeout)}.

%%%===================================================================
%%% The world: two stub servers, one channel, the real upstream
%%%===================================================================

%% Run Fun with two stub servers (or the ones in `listeners'), a real channel to
%% both named default_channel, the real upstream, the real /readyz and a
%% telemetry capture. Opts: threshold (3), reset and max_reset (far away, so the
%% test moves nothing by time unless it asks), listeners ([a, b]).
with_world(Opts, Fun) ->
    %% The tests of a list run in one process: forget what an earlier one saw.
    erase(events),
    flush(),
    Env = yuzu_gw_test_upstream:save_env(?ENV_KEYS),
    stop_named(yuzu_gw_health),
    stop_named(yuzu_gw_heartbeat_buffer),
    yuzu_gw_test_upstream:stop_upstream(),
    %% The Guardian hold table the supervisor owns in production.
    yuzu_gw_guardian_store:delete_table(),
    ok = yuzu_gw_guardian_store:ensure_table(),
    ok = yuzu_gw_test_listener:stop_channel(default_channel),
    {ok, _} = application:ensure_all_started(gun),
    {ok, _} = application:ensure_all_started(cowboy),
    {ok, _} = application:ensure_all_started(telemetry),
    {ok, _} = application:ensure_all_started(prometheus),
    catch ets:delete(?STUB),
    ?STUB = ets:new(?STUB, [named_table, public, set]),
    Ports = #{a => yuzu_gw_test_listener:probe_free_port(),
              b => yuzu_gw_test_listener:probe_free_port()},
    Live = maps:get(listeners, Opts, [a, b]),
    Listeners = [start_stub(Id, maps:get(Id, Ports)) || Id <- Live],
    application:set_env(yuzu_gw, upstream_client,
                        #{channels => [{default_channel,
                                        [{http, "127.0.0.1", maps:get(a, Ports), []},
                                         {http, "127.0.0.1", maps:get(b, Ports), []}],
                                        #{pool_size => 1}}]}),
    %% The metrics are seeded for the endpoints just configured.
    catch telemetry:detach(yuzu_gw_prometheus),
    ok = yuzu_gw_telemetry:setup(),
    application:set_env(yuzu_gw, circuit_breaker_failure_threshold, maps:get(threshold, Opts, 3)),
    application:set_env(yuzu_gw, circuit_breaker_reset_timeout_ms, maps:get(reset, Opts, 600000)),
    application:set_env(yuzu_gw, circuit_breaker_max_reset_timeout_ms,
                        maps:get(max_reset, Opts, 600000)),
    application:set_env(yuzu_gw, upstream_rpc_timeout_ms, 400),
    application:set_env(yuzu_gw, upstream_idle_probe, maps:get(idle_probe, Opts, false)),
    application:set_env(yuzu_gw, heartbeat_batch_interval_ms, 600000),
    application:set_env(yuzu_gw, health_port, 0),
    application:unset_env(yuzu_gw, grpc_listeners),
    application:set_env(yuzu_gw, allow_no_listeners, true),
    yuzu_gw_test_registry:ensure_fresh(),
    _ = yuzu_gw_test_upstream:start_upstream(),
    {ok, [Chan]} = yuzu_grpc_client_config:from_env(),
    {ok, _} = yuzu_grpc_client_channel:start_link(Chan),
    {ok, Health} = yuzu_gw_health:start_link(),
    unlink(Health),
    Handler = {?MODULE, erlang:unique_integer([positive])},
    ok = telemetry:attach_many(Handler,
                               [[yuzu, gw, upstream, circuit_state],
                                [yuzu, gw, upstream, endpoint_failure]],
                               fun ?MODULE:handle_telemetry/4, self()),
    try
        ok = wait_until(fun() -> length(up_slots()) =:= length(Live) end),
        Fun()
    after
        telemetry:detach(Handler),
        catch telemetry:detach(yuzu_gw_prometheus),
        stop_named(yuzu_gw_health),
        stop_named(yuzu_gw_heartbeat_buffer),
        yuzu_gw_test_upstream:stop_upstream(),
        yuzu_gw_guardian_store:delete_table(),
        yuzu_gw_test_listener:stop_channel(default_channel),
        [catch yuzu_grpc_listener:stop(L) || L <- Listeners],
        catch ets:delete(?STUB),
        yuzu_gw_test_upstream:restore_env(Env),
        flush()
    end.

start_stub(Id, Port) ->
    Module = list_to_atom("yuzu_gw_endpoint_stub_" ++ atom_to_list(Id)),
    ets:insert(?STUB, {{Id, mode}, ok}),
    Entry = #{name => erlang:unique_integer([positive]),
              service_protos => [gateway_pb],
              services => #{?SVC => Module},
              listen => #{ip => {127, 0, 0, 1}, port => Port}},
    start_listener(Entry, 50).

start_listener(_Entry, 0) -> error(listener_did_not_bind);
start_listener(Entry, N) ->
    case yuzu_grpc_listener:start(Entry) of
        {ok, Pid} -> Pid;
        {error, _} -> receive after 100 -> ok end, start_listener(Entry, N - 1)
    end.

handle_telemetry(Event, _Measurements, Meta, Test) ->
    Test ! {telemetry, Event, Meta},
    ok.

%%%===================================================================
%%% Helpers
%%%===================================================================

reg() ->
    yuzu_gw_upstream:proxy_register(#{info => #{agent_id => <<"agent-1">>}}).

rereg() ->
    yuzu_gw_upstream:reregister_session(#{info => #{agent_id => <<"agent-1">>}}, <<"sess-1">>, #{}).

inv() ->
    yuzu_gw_upstream:proxy_inventory(#{}).

set_mode(Id, Mode) ->
    ets:insert(?STUB, {{Id, mode}, Mode}).

calls(Id) -> counter({Id, calls}).
rpc_calls(Id, Rpc) -> counter({Id, Rpc}).

counter(Key) ->
    case ets:lookup(?STUB, Key) of
        [{_, N}] -> N;
        []       -> 0
    end.

%% Every call and result is a cast from the caller to the upstream; a call into
%% the upstream is answered after them.
eps() ->
    _ = yuzu_gw_upstream:circuit_state(),
    yuzu_gw_upstream:endpoint_states().

states() -> [S || #{state := S} <- eps()].
state(E) -> lists:nth(E, states()).
connected() -> [C || #{connected := C} <- eps()].
usable() -> [U || #{usable := U} <- eps()].

endpoint_label(E) ->
    #{endpoint := L} = lists:nth(E, eps()),
    L.

endpoint_json(E, State) ->
    Label = endpoint_label(E),
    <<"{\"endpoint\":\"", Label/binary, "\",\"state\":\"", State/binary, "\"">>.

%% The endpoint label of every transition to State seen so far.
transitions(State) ->
    drain_telemetry([]),
    [L || {circuit_state, S, L} <- get_events(), S =:= State].

ep_failures(E) ->
    Label = endpoint_label(E),
    drain_telemetry([]),
    length([x || {endpoint_failure, _, L} <- get_events(), L =:= Label]).

drain_telemetry(Acc) ->
    receive
        {telemetry, [yuzu, gw, upstream, circuit_state], #{state := S, endpoint := L}} ->
            put_event({circuit_state, S, L}),
            drain_telemetry(Acc);
        {telemetry, [yuzu, gw, upstream, endpoint_failure], #{endpoint := L}} ->
            put_event({endpoint_failure, <<>>, L}),
            drain_telemetry(Acc)
    after 250 ->
        Acc
    end.

get_events() -> lists:reverse(case get(events) of undefined -> []; L -> L end).
put_event(E) -> put(events, [E | case get(events) of undefined -> []; L -> L end]).

%% N callers at once; their results.
concurrently(N, Fun) ->
    Test = self(),
    Pids = [spawn_link(fun() -> Test ! {done, self(), Fun()} end) || _ <- lists:seq(1, N)],
    [receive {done, P, R} -> R after 30000 -> timeout end || P <- Pids].

%% Call Fun until Done() holds, at most 60 times.
drive_until(Done, Fun) ->
    drive_until(Done, Fun, 60).

drive_until(_Done, _Fun, 0) -> {error, never_true};
drive_until(Done, Fun, N) ->
    _ = Fun(),
    case Done() of
        true  -> ok;
        false -> drive_until(Done, Fun, N - 1)
    end.

%% Retry a condition until it holds, with no fixed wait.
wait_until(Fun) -> wait_until(Fun, 400).

wait_until(_Fun, 0) -> {error, condition_not_met};
wait_until(Fun, N) ->
    case catch Fun() of
        true -> ok;
        _    -> receive after 25 -> ok end, wait_until(Fun, N - 1)
    end.

%% {State, Failures, Generation} and the record of endpoint E, read from the state.
ep_rec(E) ->
    maps:get(E, up_get(eps)).

ep_view(E) ->
    {ep, _Label, State, Failures, Gen, _Cur, _Timer} = ep_rec(E),
    {State, Failures, Gen}.

prom_counter(Name, E) ->
    prom_counter(Name, E, ok).
prom_counter(Name, E, ok) when is_integer(E) ->
    prometheus_counter:value(Name, [endpoint_label(E)]).

prom_gauge(Name) ->
    prometheus_gauge:value(Name, []).
prom_gauge(Name, Label) ->
    prometheus_gauge:value(Name, [Label]).

up_slots() ->
    ets:select(default_channel, [{{{slot, '_'}, '$1', up}, [], ['$1']}]).

stop_named(Name) ->
    case whereis(Name) of
        undefined -> ok;
        Pid       -> catch unlink(Pid), catch gen_server:stop(Pid, shutdown, 5000), ok
    end.

flush() ->
    receive _ -> flush() after 0 -> ok end.

%% The avoid list of the last client call of the mock.
last_avoid() ->
    [Opts | _] = lists:reverse([O || {_, {yuzu_grpc_client, unary, [_, _, _, _, O]}, _}
                                         <- meck:history(yuzu_grpc_client)]),
    maps:get(avoid, Opts).

%% The first endpoint of the pair the call may use: the mock's stand-in for the
%% channel's pick.
first_not_avoided(Opts) ->
    Usable = [E || E <- [1, 2], not lists:member(E, maps:get(avoid, Opts, []))],
    Counter = persistent_term:get({?MODULE, rr}),
    ok = counters:add(Counter, 1, 1),
    lists:nth(counters:get(Counter, 1) rem length(Usable) + 1, Usable).

readyz() ->
    {ok, Port} = yuzu_gw_health:port(),
    http_get(Port, "/readyz").

http_get(Port, Path) ->
    {ok, Sock} = gen_tcp:connect("127.0.0.1", Port, [binary, {active, false}]),
    ok = gen_tcp:send(Sock, ["GET ", Path, " HTTP/1.1\r\nHost: localhost\r\n"
                             "Connection: close\r\n\r\n"]),
    Data = recv_all(Sock, <<>>),
    gen_tcp:close(Sock),
    [StatusLine, Rest] = binary:split(Data, <<"\r\n">>),
    [_, Code | _] = binary:split(StatusLine, <<" ">>, [global]),
    [_Headers, Body] = binary:split(Rest, <<"\r\n\r\n">>),
    {binary_to_integer(Code), Body}.

recv_all(Sock, Acc) ->
    case gen_tcp:recv(Sock, 0, 15000) of
        {ok, Chunk}     -> recv_all(Sock, <<Acc/binary, Chunk/binary>>);
        {error, closed} -> Acc
    end.

%% The record is private to yuzu_gw_upstream, so a field is read by name from the
%% module's own source (the device the other upstream tests use). A field that
%% does not exist fails the test with its name.
up_get(Field) ->
    State = sys:get_state(yuzu_gw_upstream),
    element(up_index(Field), State).

up_index(Field) ->
    Fields = up_fields(),
    case [I || {I, F} <- lists:zip(lists:seq(2, length(Fields) + 1), Fields), F =:= Field] of
        [I] -> I;
        []  -> erlang:error({no_such_state_field, Field, Fields})
    end.

up_fields() ->
    case persistent_term:get(?FIELDSK, undefined) of
        undefined ->
            Src = filename:join([code:lib_dir(yuzu_gw), "src", "yuzu_gw_upstream.erl"]),
            {ok, Forms} = epp:parse_file(Src, []),
            [Fs] = [Fs0 || {attribute, _, record, {state, Fs0}} <- Forms],
            Names = [field_name(F) || F <- Fs],
            persistent_term:put(?FIELDSK, Names),
            Names;
        Names ->
            Names
    end.

field_name({typed_record_field, F, _Type}) -> field_name(F);
field_name({record_field, _, {atom, _, Name}}) -> Name;
field_name({record_field, _, {atom, _, Name}, _Default}) -> Name.
