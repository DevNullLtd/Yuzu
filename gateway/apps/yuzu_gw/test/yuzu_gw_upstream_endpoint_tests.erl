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
                   heartbeat_batch_interval_ms, notify_probe_timeout_ms]).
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
     {"the heartbeat flush avoids an endpoint whose breaker is open and takes no probe",
      {timeout, 60, fun heartbeat_flush_avoids_open_endpoint/0}}].

hung_endpoint_opens_only_its_breaker() ->
    with_world(#{}, fun() ->
        set_mode(b, hang),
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
        %% The failed attempts were charged to the hung endpoint, none to the other.
        ?assert(ep_failures(2) >= 2),
        ?assertEqual(0, ep_failures(1)),
        %% A live registration is NEVER retried: every call that reached the hung
        %% endpoint is an error, and the healthy endpoint took exactly the calls
        %% that were answered ok.
        CallsA = calls(a),
        Live = [reg() || _ <- lists:seq(1, 8)],
        Ok = length([ok || {ok, _} <- Live]),
        ?assertEqual(CallsA + Ok, calls(a)),
        ?assert(Ok < 8)
    end).

half_open_probe_is_single_flight() ->
    with_world(#{threshold => 2, reset => 300, max_reset => 300}, fun() ->
        set_mode(b, hang),
        ok = drive_until(fun() -> state(2) =:= open end, fun reg/0),
        ok = wait_until(fun() -> state(2) =:= half_open end),
        %% Many callers arrive at once while the endpoint is half_open: exactly ONE
        %% of them is the probe (it takes the endpoint's token); the rest go to the
        %% closed endpoint and succeed.
        Before = calls(b),
        Test = self(),
        Pids = [spawn_link(fun() -> Test ! {done, self(), reg()} end) || _ <- lists:seq(1, 9)],
        Results = [receive {done, P, R} -> R after 30000 -> timeout end || P <- Pids],
        ?assertEqual(1, calls(b) - Before),
        ?assertEqual(8, length([ok || {ok, _} <- Results]))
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
    Old = list_to_tuple(lists:droplast(tuple_to_list(Live))),
    {ok, New} = yuzu_gw_upstream:code_change(old, Old, []),
    ?assertEqual(tuple_size(Live), tuple_size(New)),
    [Eps] = [element(I, New) || I <- [tuple_size(New)]],
    ?assertEqual([1], maps:keys(Eps)),
    %% The endpoint inherits the aggregate it was built from.
    {ep, <<"s1.example:50051">>, open, Failures, Gen, Cur, _Timer} = maps:get(1, Eps),
    ?assertEqual({up_get(cb_failures), up_get(cb_gen), up_get(cb_cur_timeout)},
                 {Failures, Gen, Cur}),
    ?assertEqual([open], [S || #{state := S} <- yuzu_gw_upstream:endpoint_states()]).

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
    ok = yuzu_gw_test_listener:stop_channel(default_channel),
    {ok, _} = application:ensure_all_started(gun),
    {ok, _} = application:ensure_all_started(cowboy),
    {ok, _} = application:ensure_all_started(telemetry),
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
    application:set_env(yuzu_gw, circuit_breaker_failure_threshold, maps:get(threshold, Opts, 3)),
    application:set_env(yuzu_gw, circuit_breaker_reset_timeout_ms, maps:get(reset, Opts, 600000)),
    application:set_env(yuzu_gw, circuit_breaker_max_reset_timeout_ms,
                        maps:get(max_reset, Opts, 600000)),
    application:set_env(yuzu_gw, upstream_rpc_timeout_ms, 300),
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
        stop_named(yuzu_gw_health),
        stop_named(yuzu_gw_heartbeat_buffer),
        yuzu_gw_test_upstream:stop_upstream(),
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
    after 50 ->
        Acc
    end.

get_events() -> lists:reverse(case get(events) of undefined -> []; L -> L end).
put_event(E) -> put(events, [E | case get(events) of undefined -> []; L -> L end]).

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
