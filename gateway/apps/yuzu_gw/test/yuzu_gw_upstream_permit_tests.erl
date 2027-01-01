%%%-------------------------------------------------------------------
%%% @doc ProxyRegister and ProxyInventory run in the caller, under a permit.
%%%
%%% yuzu_gw_upstream:proxy_register/1,2 and proxy_inventory/1,2 make the RPC in
%%% the calling process (the gRPC request's own runner) after a permit from
%%% yuzu_gw_upstream_regulator; the upstream gen_server only owns the breaker.
%%% These tests pin what that buys, through the public API only:
%%%
%%%   - a burst far above the permit count is served in parallel, every call
%%%     inside its deadline, none refused (the bounded wait queue absorbs it);
%%%   - a caller whose deadline passes while it waits for a permit makes no
%%%     RPC (it has given up; the server must not see a registration for it);
%%%   - a permit holder that is killed mid-RPC frees its permit;
%%%   - a full wait queue refuses at once with `overloaded';
%%%   - a Register the queue cannot serve inside half of its time is refused at
%%%     once, not left to wait out its deadline;
%%%   - a call cut short by its caller's own deadline is not a server failure,
%%%     and one that had its full time is.
%%%
%%% The mocked yuzu_grpc_client:unary/5 records the in-flight count in an ETS
%%% table this module creates and deletes, so peak concurrency is measured, not
%%% inferred.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_upstream_permit_tests).
-include_lib("eunit/include/eunit.hrl").

-define(TAB, yuzu_gw_upstream_permit_tests_tab).
-define(ENV_KEYS, [upstream_call_timeout_ms, upstream_register_concurrency,
                   upstream_register_queue_max, upstream_inventory_concurrency,
                   upstream_rpc_timeout_ms,
                   upstream_inventory_queue_max, circuit_breaker_failure_threshold,
                   circuit_breaker_reset_timeout_ms, circuit_breaker_max_reset_timeout_ms]).

permit_test_() ->
    {foreach,
     fun setup/0,
     fun cleanup/1,
     [{timeout, 60, {"a burst of 600 Registers against 48 permits: all served, in parallel, "
                     "inside the deadline", fun burst_is_served_in_parallel/0}},
      {timeout, 30, {"a caller whose deadline passes while it waits for a permit makes no RPC",
                     fun expired_waiter_makes_no_rpc/0}},
      {timeout, 30, {"a permit holder killed mid-RPC frees its permit",
                     fun killed_holder_frees_permit/0}},
      {timeout, 30, {"a full wait queue refuses at once with overloaded",
                     fun full_queue_refuses/0}},
      {timeout, 30, {"inventory has its own pool: a held Register pool does not block it",
                     fun inventory_pool_is_separate/0}},
      {timeout, 30, {"the RPC deadline handed to the client is below the caller's",
                     fun rpc_timeout_is_below_caller_deadline/0}},
      {timeout, 30, {"a Register that cannot be served in half of its time is refused at once",
                     fun hopeless_wait_is_refused_at_once/0}},
      {timeout, 30, {"a permit handed back without a call says nothing about the server's pace",
                     fun unused_permit_is_not_measured/0}},
      {timeout, 30, {"too long is more than half of the time left, and is counted as such",
                     fun wait_too_long_is_half_of_the_time_left/0}},
      {timeout, 30, {"registers refused for the queue are told to return in turn",
                     fun refused_registers_get_successive_turns/0}},
      {timeout, 30, {"a recovered server shortens the turns given out next",
                     fun turns_come_near_again_when_the_server_recovers/0}},
      {timeout, 30, {"a short stall of the server does not lengthen the turns",
                     fun a_short_stall_does_not_lengthen_the_turns/0}},
      {"a stall hardly moves the price of a turn", fun averages_after_a_stall/0},
      {"the price of a turn follows a server that stays slower",
       fun averages_follow_a_slower_server/0},
      {"the price of a turn follows a mix of fast and slow calls", fun averages_follow_a_mix/0},
      {"the price of a turn falls when the server gets faster", fun averages_after_a_recovery/0},
      {timeout, 30, {"a refusal that agents would not get uses no turn",
                     fun a_refusal_agents_would_not_get_uses_no_turn/0}},
      {timeout, 30, {"the time of a call cut short is a lower bound",
                     fun a_call_cut_short_is_a_lower_bound/0}},
      {timeout, 30, {"callers with a very short deadline use no turns",
                     fun short_deadlines_use_no_turns/0}},
      {timeout, 30, {"a caller with a very long deadline does not skip the outlook bound",
                     fun a_long_deadline_does_not_skip_the_outlook/0}},
      {timeout, 30, {"a holder that was killed is not measured as a fast call",
                     fun killed_holder_is_not_a_fast_call/0}},
      {timeout, 30, {"a permit under which no call was made is not measured",
                     fun no_call_is_not_measured/0}},
      {timeout, 30, {"the regulator runs at high priority", fun regulator_priority_is_high/0}},
      {timeout, 30, {"a timeout forced by the caller's own deadline does not open the breaker",
                     fun cut_short_timeout_is_not_a_failure/0}},
      {timeout, 30, {"a call cut short does not wipe out the failures before it",
                     fun cut_short_timeout_is_not_a_success/0}},
      {timeout, 30, {"a probe cut short leaves the breaker half open, and the next one decides",
                     fun cut_short_probe_leaves_half_open/0}},
      {timeout, 30, {"a timeout of a call that had its full time opens the breaker",
                     fun full_timeout_is_a_failure/0}},
      {timeout, 30, {"a long upstream_rpc_timeout_ms does not hide a hung server",
                     fun long_rpc_timeout_still_counts/0}},
      {timeout, 30, {"any other failure of a short call still opens the breaker",
                     fun other_failure_of_a_short_call_counts/0}}]}.

setup() ->
    {ok, _} = application:ensure_all_started(telemetry),
    Prev = yuzu_gw_test_upstream:save_env(?ENV_KEYS),
    yuzu_gw_test_upstream:stop_upstream(),
    catch meck:unload(yuzu_grpc_client),
    ok = meck:new(yuzu_grpc_client, [non_strict, no_link]),
    ?TAB = ets:new(?TAB, [named_table, public, set]),
    ets:insert(?TAB, [{inflight, 0}, {peak, 0}]),
    %% Failures never trip the breaker in these tests.
    yuzu_gw_test_upstream:set_breaker_env(1000),
    Prev.

cleanup(Prev) ->
    yuzu_gw_test_upstream:stop_upstream(),
    catch meck:unload(yuzu_grpc_client),
    catch ets:delete(?TAB),
    yuzu_gw_test_upstream:restore_env(Prev),
    ok.

%%--------------------------------------------------------------------

burst_is_served_in_parallel() ->
    application:set_env(yuzu_gw, upstream_call_timeout_ms, 5000),
    mock_latency(50),
    _ = yuzu_gw_test_upstream:start_upstream(),
    N = 600,
    T0 = erlang:monotonic_time(millisecond),
    Results = run_callers(N, fun(I) -> yuzu_gw_upstream:proxy_register(req(I)) end, 20000),
    Elapsed = erlang:monotonic_time(millisecond) - T0,
    Refused = [R || R <- Results, element(1, R) =/= ok],
    Peak = ets:lookup_element(?TAB, peak, 2),
    ?debugFmt("burst: ~b callers, ~b refused, peak ~b in flight, ~b ms", [N, length(Refused), Peak, Elapsed]),
    ?assertEqual([], lists:usort(Refused)),
    ?assert(Peak > 1),
    ?assert(Peak =< 48),
    ?assert(Elapsed < 5000).

expired_waiter_makes_no_rpc() ->
    application:set_env(yuzu_gw, upstream_register_concurrency, 1),
    application:set_env(yuzu_gw, upstream_call_timeout_ms, 600),
    mock_hold_first(),
    _ = yuzu_gw_test_upstream:start_upstream(),
    Test = self(),
    Holder = spawn(fun() -> Test ! {done, self(), yuzu_gw_upstream:proxy_register(req(<<"hold">>))} end),
    {held, Rpc} = receive {held, _} = H -> H after 5000 -> error(no_hold) end,
    %% The waiter reports its answer and then stays alive: a caller that has
    %% given up is not a dead one, so nothing may rely on it having exited.
    Waiter = spawn(fun() ->
                       Test ! {done, self(), yuzu_gw_upstream:proxy_register(req(<<"late">>))},
                       receive stop -> ok after 10000 -> ok end
                   end),
    WaiterResult = receive {done, Waiter, R} -> R after 5000 -> error(waiter_hung) end,
    ?assertMatch({error, _}, WaiterResult),
    ?assert(is_process_alive(Waiter)),
    %% Free the holder and give the upstream every chance to run the stale request.
    Rpc ! go,
    receive {done, Holder, _} -> ok after 5000 -> error(holder_hung) end,
    timer:sleep(200),
    Waiter ! stop,
    ?assertEqual([<<"hold">>], rpc_tokens()).

killed_holder_frees_permit() ->
    application:set_env(yuzu_gw, upstream_register_concurrency, 1),
    application:set_env(yuzu_gw, upstream_call_timeout_ms, 3000),
    mock_hold_first(),
    _ = yuzu_gw_test_upstream:start_upstream(),
    Holder = spawn(fun() -> yuzu_gw_upstream:proxy_register(req(<<"hold">>)) end),
    {held, _Rpc} = receive {held, _} = H -> H after 5000 -> error(no_hold) end,
    Mon = monitor(process, Holder),
    exit(Holder, kill),
    receive {'DOWN', Mon, process, Holder, _} -> ok after 5000 -> error(not_dead) end,
    ?assertMatch({ok, _}, yuzu_gw_upstream:proxy_register(req(<<"next">>))),
    %% done/1 is a cast: wait for the regulator to have taken it.
    await_register(fun(#{held := H, waiting := W}) -> H =:= 0 andalso W =:= 0 end).

full_queue_refuses() ->
    application:set_env(yuzu_gw, upstream_register_concurrency, 1),
    application:set_env(yuzu_gw, upstream_register_queue_max, 2),
    application:set_env(yuzu_gw, upstream_call_timeout_ms, 3000),
    mock_hold_first(),
    _ = yuzu_gw_test_upstream:start_upstream(),
    Test = self(),
    _Holder = spawn(fun() -> Test ! {done, hold, yuzu_gw_upstream:proxy_register(req(<<"hold">>))} end),
    {held, Rpc} = receive {held, _} = H -> H after 5000 -> error(no_hold) end,
    Q1 = spawn(fun() -> Test ! {done, q1, yuzu_gw_upstream:proxy_register(req(<<"q1">>))} end),
    Q2 = spawn(fun() -> Test ! {done, q2, yuzu_gw_upstream:proxy_register(req(<<"q2">>))} end),
    await_waiting(2),
    ?assertEqual({error, overloaded}, yuzu_gw_upstream:proxy_register(req(<<"over">>))),
    Rpc ! go,
    [receive {done, Who, R} -> ?assertMatch({ok, _}, R) after 5000 -> error({hung, Who}) end
     || Who <- [hold, q1, q2]],
    _ = {Q1, Q2},
    ?assertEqual([<<"hold">>, <<"q1">>, <<"q2">>], lists:sort(rpc_tokens())).

inventory_pool_is_separate() ->
    application:set_env(yuzu_gw, upstream_register_concurrency, 1),
    application:set_env(yuzu_gw, upstream_call_timeout_ms, 3000),
    mock_hold_first(),
    _ = yuzu_gw_test_upstream:start_upstream(),
    _Holder = spawn(fun() -> yuzu_gw_upstream:proxy_register(req(<<"hold">>)) end),
    {held, Rpc} = receive {held, _} = H -> H after 5000 -> error(no_hold) end,
    ?assertMatch({ok, _}, yuzu_gw_upstream:proxy_inventory(#{agent_id => <<"inv">>})),
    Rpc ! go.

rpc_timeout_is_below_caller_deadline() ->
    application:set_env(yuzu_gw, upstream_call_timeout_ms, 3000),
    Test = self(),
    ok = meck:expect(yuzu_grpc_client, unary,
                     fun(_Meta, _Path, _Req, _Def, Opts) ->
                         Test ! {opts, Opts},
                         {ok, #{session_id => <<"s">>}, #{}}
                     end),
    _ = yuzu_gw_test_upstream:start_upstream(),
    Deadline = erlang:monotonic_time(millisecond) + 2000,
    ?assertMatch({ok, _}, yuzu_gw_upstream:proxy_register(req(<<"d">>), #{deadline => Deadline})),
    Opts = receive {opts, O} -> O after 1000 -> error(no_rpc) end,
    Timeout = maps:get(timeout, Opts),
    ?assert(Timeout > 0),
    ?assert(Timeout < 2000).

%% One permit, and calls measured at about 200 ms each. With ten waiting, the
%% next one is about 2.2 s away: a caller with 2 s left is refused at once, a
%% caller with 30 s left waits and is served.
hopeless_wait_is_refused_at_once() ->
    application:set_env(yuzu_gw, upstream_register_concurrency, 1),
    mock_latency(200),
    _ = yuzu_gw_test_upstream:start_upstream(),
    ?assertMatch({ok, _}, register_within(<<"measured">>, 30000)),
    Test = self(),
    [spawn(fun() -> Test ! {done, I, register_within(I, 30000)} end) || I <- lists:seq(1, 11)],
    await_waiting(10),
    T0 = erlang:monotonic_time(millisecond),
    ?assertMatch({error, {overloaded, _}}, register_within(<<"hopeless">>, 2000)),
    ?assert(erlang:monotonic_time(millisecond) - T0 < 500),
    ?assertMatch({ok, _}, register_within(<<"patient">>, 30000)),
    [receive {done, I, R} -> ?assertMatch({ok, _}, R) after 10000 -> error({hung, I}) end
     || I <- lists:seq(1, 11)],
    ?assertNot(lists:member(<<"hopeless">>, rpc_tokens())).

%% The refusal is counted under its own reason, and "half of the time left" is
%% half: with a wait of about 1.5 s, 2.5 s is too little and 5 s is enough.
wait_too_long_is_half_of_the_time_left() ->
    application:set_env(yuzu_gw, upstream_register_concurrency, 1),
    _ = yuzu_gw_test_upstream:start_upstream(),
    Holders = busy_at(500, 2),
    Test = self(),
    ok = telemetry:attach(?MODULE, [yuzu, gw, upstream, permit_refused],
                          fun(_, _, Meta, _) -> Test ! {refused, Meta} end, none),
    try
        ?assertMatch({error, {overloaded, _}}, ask(2500)),
        receive {refused, Meta} ->
                ?assertMatch(#{class := register, reason := wait_too_long}, Meta)
        after 1000 -> error(not_counted)
        end
    after
        telemetry:detach(?MODULE)
    end,
    Waiter = spawn(fun() -> ask(5000) end),
    await_waiting(3),
    kill([Waiter | Holders]).

%% One permit and calls of 1 s, so one turn a second: registers refused one
%% after the other are told to return one after the other, not all at once, and
%% never more than a minute away.
refused_registers_get_successive_turns() ->
    application:set_env(yuzu_gw, upstream_register_concurrency, 1),
    _ = yuzu_gw_test_upstream:start_upstream(),
    Holders = full_at(1000),
    Returns = [refused_for(30000) || _ <- lists:seq(1, 80)],
    %% After about 15 waiting, less the lead of 5 s.
    ?assert(hd(Returns) > 5000),
    ?assert(hd(Returns) < 20000),
    ?assertEqual(Returns, lists:sort(Returns)),
    ?assert(length(lists:usort(Returns)) > 8),
    ?assertEqual(60000, lists:last(Returns)),
    kill(Holders).

%% The server was slow and has recovered: the turns given out while it was slow
%% must not keep the agents refused now away (the first version kept the TIME
%% of the last turn, and permits stood idle for up to a minute).
turns_come_near_again_when_the_server_recovers() ->
    application:set_env(yuzu_gw, upstream_register_concurrency, 1),
    _ = yuzu_gw_test_upstream:start_upstream(),
    Slow = full_at(1000),
    _ = [refused_for(30000) || _ <- lists:seq(1, 80)],
    ?assertEqual(60000, refused_for(30000)),
    kill(Slow),
    await_register(fun(#{held := H, waiting := W}) -> H =:= 0 andalso W =:= 0 end),
    _ = [begin {ok, P} = ask(30000), ok = yuzu_gw_upstream_regulator:done(P) end
         || _ <- lists:seq(1, 120)],
    %% The pace is about 22 ms now, so four places in the queue are about 90 ms.
    Holders = busy(3),
    ?assert(refused_for(100) < 5000),
    kill(Holders).

%% A few calls that a stall held up must not send agents away for long: after
%% them the pace of the queue bound is about four times as high, and would price
%% the 120 or so turns here at 40 s and more.
a_short_stall_does_not_lengthen_the_turns() ->
    application:set_env(yuzu_gw, upstream_register_concurrency, 1),
    _ = yuzu_gw_test_upstream:start_upstream(),
    _ = [teach(100) || _ <- lists:seq(1, 10)],
    _ = [teach(2000) || _ <- lists:seq(1, 5)],
    Holders = fill(),
    _ = [refused_for(30000) || _ <- lists:seq(1, 80)],
    ?assert(refused_for(30000) < 20000),
    kill(Holders).

%% 100 calls of 5 s in a server of 100 ms (two for each permit): the price of a
%% turn rises by less than half and is never set to the fast average.
averages_after_a_stall() ->
    Before = calls(200, 100.0, {undefined, undefined, 0}),
    {Pace, Steady, _} = Stalled = calls(100, 5000.0, Before),
    ?assert(Pace > 4000),
    ?assert(Steady < 150),
    {Pace1, Steady1, Gap} = calls(300, 100.0, Stalled),
    ?assert(Pace1 < 110),
    ?assert(Steady1 < 150),
    ?assertEqual(0, Gap).

%% A server that stays slower, after a quiet time with fast calls: the price of
%% a turn is the real one within 600 calls.
averages_follow_a_slower_server() ->
    Before = calls(200, 8.0, {undefined, undefined, 0}),
    {_, Early, _} = calls(100, 800.0, Before),
    ?assert(Early < 20),
    {_, Steady, _} = calls(600, 800.0, Before),
    ?assert(Steady > 700).

%% Every fifth call is slow (the mean is 84 ms): one call may count for little,
%% but the price of a turn must not stay at that of the fast calls.
averages_follow_a_mix() ->
    {_, Steady, _} =
        lists:foldl(fun(N, A) ->
                            Ms = case N rem 5 of 0 -> 400.0; _ -> 5.0 end,
                            yuzu_gw_upstream_regulator:averages(Ms, A)
                    end, {undefined, undefined, 0}, lists:seq(1, 1000)),
    ?assert(Steady > 30).

%% Both fall at once for the price when the server gets faster.
averages_after_a_recovery() ->
    Before = calls(200, 1000.0, {undefined, undefined, 0}),
    {Pace, Steady, _} = calls(100, 10.0, Before),
    ?assert(min(Pace, Steady) < 60).

calls(N, Ms, Averages) ->
    lists:foldl(fun(_, A) -> yuzu_gw_upstream_regulator:averages(Ms, A) end, Averages,
                lists:seq(1, N)).

%% A caller with 21 s left is refused for a queue that an agent still joins: that
%% must not move the turns that agents get later.
a_refusal_agents_would_not_get_uses_no_turn() ->
    application:set_env(yuzu_gw, upstream_register_concurrency, 1),
    _ = yuzu_gw_test_upstream:start_upstream(),
    Holders = busy_at(1000, 11),
    First = refused_for(21000),
    _ = [refused_for(21000) || _ <- lists:seq(1, 200)],
    ?assert(refused_for(21000) =< First + 1000),
    kill(Holders).

%% The time of a call that its caller's deadline ended is a lower bound: a short
%% one must not make the server look fast, a long one counts.
a_call_cut_short_is_a_lower_bound() ->
    application:set_env(yuzu_gw, upstream_register_concurrency, 1),
    _ = yuzu_gw_test_upstream:start_upstream(),
    teach(1000),
    _ = [begin {ok, P} = ask(30000), ok = yuzu_gw_upstream_regulator:cut_short(P) end
         || _ <- lists:seq(1, 200)],
    Holders = busy(11),
    ?assertMatch({error, {overloaded, _}}, ask(21000)),
    kill(Holders).

%% A caller with a very short deadline is refused for almost any queue, so it
%% must not use up turns: it could push those of real agents out at will.
short_deadlines_use_no_turns() ->
    application:set_env(yuzu_gw, upstream_register_concurrency, 1),
    _ = yuzu_gw_test_upstream:start_upstream(),
    Holders = full_at(1000),
    First = refused_for(1000),
    _ = [refused_for(1000) || _ <- lists:seq(1, 200)],
    ?assert(refused_for(30000) =< First + 1000),
    kill(Holders).

%% A caller that names a day as its deadline is judged like one with an agent's.
a_long_deadline_does_not_skip_the_outlook() ->
    application:set_env(yuzu_gw, upstream_register_concurrency, 1),
    _ = yuzu_gw_test_upstream:start_upstream(),
    Holders = full_at(1000),
    ?assertMatch({error, {overloaded, _}}, ask(24 * 3600 * 1000)),
    kill(Holders).

%% A Register reset as soon as it has its permit is not a fast server.
killed_holder_is_not_a_fast_call() ->
    application:set_env(yuzu_gw, upstream_register_concurrency, 1),
    _ = yuzu_gw_test_upstream:start_upstream(),
    teach(500),
    [begin
         {Pid, Mon} = spawn_monitor(fun() -> {ok, _} = ask(30000), exit(reset) end),
         receive {'DOWN', Mon, process, Pid, Why} -> ?assertEqual(reset, Why) end
     end || _ <- lists:seq(1, 300)],
    Holders = busy(2),
    ?assertMatch({error, {overloaded, _}}, ask(2500)),
    kill(Holders).

%% The same through the upstream: callers that were granted a permit after the
%% breaker opened made no call, and the pace must not be taken from them.
no_call_is_not_measured() ->
    application:set_env(yuzu_gw, upstream_register_concurrency, 1),
    yuzu_gw_test_upstream:set_breaker_env(1),
    Test = self(),
    ok = meck:expect(yuzu_grpc_client, unary,
                     fun(_Meta, _Path, _Req, _Def, _Opts) ->
                         Test ! {held, self()},
                         receive go -> ok after 10000 -> ok end,
                         {error, econnrefused}
                     end),
    _ = yuzu_gw_test_upstream:start_upstream(),
    N = 200,
    _ = [spawn(fun() -> Test ! {done, register_within(I, 30000)} end) || I <- lists:seq(1, N)],
    await_waiting(N - 1),
    timer:sleep(500),
    release_calls(N),
    ?assertEqual(open, yuzu_gw_upstream:circuit_state()),
    ?assert(length(rpc_tokens()) < 10),
    Holders = busy(2),
    ?assertMatch({error, {overloaded, _}}, ask(2000)),
    kill(Holders).

%% Permits handed back unused (the breaker opened while the caller waited) must
%% not teach the regulator that the server answers in no time.
unused_permit_is_not_measured() ->
    application:set_env(yuzu_gw, upstream_register_concurrency, 1),
    mock_latency(200),
    _ = yuzu_gw_test_upstream:start_upstream(),
    ?assertMatch({ok, _}, register_within(<<"measured">>, 30000)),
    Far = erlang:monotonic_time(millisecond) + 30000,
    [begin
         {ok, P} = yuzu_gw_upstream_regulator:ask(register, Far),
         ok = yuzu_gw_upstream_regulator:unused(P)
     end || _ <- lists:seq(1, 500)],
    Test = self(),
    [spawn(fun() -> Test ! {done, I, register_within(I, 30000)} end) || I <- lists:seq(1, 11)],
    await_waiting(10),
    ?assertMatch({error, {overloaded, _}}, register_within(<<"hopeless">>, 2000)),
    [receive {done, I, _} -> ok after 10000 -> error({hung, I}) end || I <- lists:seq(1, 11)].

regulator_priority_is_high() ->
    _ = yuzu_gw_test_upstream:start_upstream(),
    ?assertEqual({priority, high},
                 process_info(whereis(yuzu_gw_upstream_regulator), priority)).

cut_short_timeout_is_not_a_failure() ->
    yuzu_gw_test_upstream:set_breaker_env(1),
    _ = yuzu_gw_test_upstream:start_upstream(),
    [begin
         mock_result(Result),
         ?assertMatch({error, _}, register_within(<<"late">>, 2000)),
         _ = sys:get_state(yuzu_gw_upstream),
         ?assertEqual(closed, yuzu_gw_upstream:circuit_state())
     end || Result <- timeouts()].

cut_short_timeout_is_not_a_success() ->
    yuzu_gw_test_upstream:set_breaker_env(2),
    _ = yuzu_gw_test_upstream:start_upstream(),
    mock_result({error, timeout}),
    ?assertEqual(closed, state_after(30000)),
    ?assertEqual(closed, state_after(2000)),
    ?assertEqual(open, state_after(30000)).

cut_short_probe_leaves_half_open() ->
    yuzu_gw_test_upstream:set_breaker_env(1),
    application:set_env(yuzu_gw, circuit_breaker_reset_timeout_ms, 200),
    _ = yuzu_gw_test_upstream:start_upstream(),
    mock_result({error, timeout}),
    ?assertEqual(open, state_after(30000)),
    await_half_open(500),
    ?assertEqual(half_open, state_after(2000)),
    ?assertEqual(half_open, state_after(2000)),
    ?assertEqual(open, state_after(30000)).

%% The breaker after one Register whose caller gives up in Ms.
state_after(Ms) ->
    ?assertMatch({error, _}, register_within(<<"call">>, Ms)),
    _ = sys:get_state(yuzu_gw_upstream),
    yuzu_gw_upstream:circuit_state().

await_half_open(0) -> error(not_half_open);
await_half_open(N) ->
    case yuzu_gw_upstream:circuit_state() of
        half_open -> ok;
        _         -> timer:sleep(10), await_half_open(N - 1)
    end.

full_timeout_is_a_failure() ->
    [begin
         yuzu_gw_test_upstream:set_breaker_env(1),
         _ = yuzu_gw_test_upstream:start_upstream(),
         mock_result(Result),
         ?assertMatch({error, _}, register_within(<<"hung">>, 30000)),
         _ = sys:get_state(yuzu_gw_upstream),
         ?assertEqual(open, yuzu_gw_upstream:circuit_state()),
         yuzu_gw_test_upstream:stop_upstream()
     end || Result <- timeouts()].

%% With an RPC time above the agents' own deadline every call is cut short by
%% the caller. One that had the default 5 s or more is still held against the server.
long_rpc_timeout_still_counts() ->
    application:set_env(yuzu_gw, upstream_rpc_timeout_ms, 60000),
    yuzu_gw_test_upstream:set_breaker_env(1),
    _ = yuzu_gw_test_upstream:start_upstream(),
    mock_result({error, timeout}),
    ?assertMatch({error, _}, register_within(<<"hung">>, 10000)),
    _ = sys:get_state(yuzu_gw_upstream),
    ?assertEqual(open, yuzu_gw_upstream:circuit_state()).

other_failure_of_a_short_call_counts() ->
    yuzu_gw_test_upstream:set_breaker_env(1),
    _ = yuzu_gw_test_upstream:start_upstream(),
    mock_result({error, econnrefused}),
    ?assertMatch({error, _}, register_within(<<"refused">>, 2000)),
    _ = sys:get_state(yuzu_gw_upstream),
    ?assertEqual(open, yuzu_gw_upstream:circuit_state()).

%%--------------------------------------------------------------------
%% Plumbing
%%--------------------------------------------------------------------

req(I) when is_integer(I) -> req(integer_to_binary(I));
req(Token) -> #{enrollment => #{token => Token}, info => #{agent_id => Token}}.

token(Req) -> maps:get(token, maps:get(enrollment, Req, #{}), undefined).

%% Every call takes Ms, and the in-flight count and its peak are recorded.
mock_latency(Ms) ->
    ok = meck:expect(yuzu_grpc_client, unary,
                     fun(_Meta, _Path, _Req, _Def, _Opts) ->
                         In = ets:update_counter(?TAB, inflight, 1),
                         bump_peak(In),
                         timer:sleep(Ms),
                         ets:update_counter(?TAB, inflight, -1),
                         {ok, #{session_id => <<"s">>}, #{}}
                     end).

bump_peak(In) ->
    [{peak, P}] = ets:lookup(?TAB, peak),
    case In > P of
        true -> ets:insert(?TAB, {peak, In});
        false -> ok
    end.

%% A register permit asked of the regulator itself, by a caller with Ms left.
ask(Ms) ->
    yuzu_gw_upstream_regulator:ask(register, erlang:monotonic_time(millisecond) + Ms).

refused_for(Ms) ->
    {error, {overloaded, Return}} = ask(Ms),
    Return.

%% The first timed call sets the pace: one of Ms.
teach(Ms) ->
    {ok, P} = ask(30000),
    timer:sleep(Ms),
    ok = yuzu_gw_upstream_regulator:done(P).

%% Processes that take the one permit and N places in the queue behind it, and
%% keep them until kill/1.
busy(N) ->
    Pids = [spawn(fun() -> {ok, _} = ask(30000), timer:sleep(60000) end)
            || _ <- lists:seq(1, N + 1)],
    await_waiting(N),
    Pids.

busy_at(PaceMs, N) ->
    teach(PaceMs),
    busy(N).

%% The queue as long as callers with an agent's deadline make it at this pace:
%% the next one is refused.
full_at(PaceMs) ->
    teach(PaceMs),
    fill().

%% Add callers until one is refused. Not a computed number: the pace is a
%% measured time, longer on a loaded machine.
fill() -> fill([]).

fill(Pids) ->
    Self = self(),
    Pid = spawn(fun() ->
                        case ask(30000) of
                            {ok, _}    -> timer:sleep(60000);
                            {error, _} -> Self ! {refused, self()}
                        end
                end),
    case joined(Pid, length(Pids) + 1, erlang:monotonic_time(millisecond) + 5000) of
        true  -> fill([Pid | Pids]);
        false -> Pids
    end.

%% Whether Pid is the Nth that holds or waits for a permit; false: refused.
joined(Pid, N, Deadline) ->
    receive
        {refused, Pid} -> false
    after 1 ->
        #{register := #{held := H, waiting := W}} = yuzu_gw_upstream_regulator:snapshot(),
        case H + W >= N of
            true  -> true;
            false ->
                ?assert(erlang:monotonic_time(millisecond) < Deadline),
                joined(Pid, N, Deadline)
        end
    end.

kill(Pids) ->
    [exit(P, kill) || P <- Pids],
    ok.

%% Let every blocked call go until N callers have their answer.
release_calls(0) -> ok;
release_calls(N) ->
    receive
        {held, P}             -> P ! go, release_calls(N);
        {done, {error, _}}    -> release_calls(N - 1)
    after 10000 -> error({no_answer, N})
    end.

%% A Register whose caller gives up in Ms.
register_within(Token, Ms) ->
    yuzu_gw_upstream:proxy_register(
      req(Token), #{deadline => erlang:monotonic_time(millisecond) + Ms}).

mock_result(Result) ->
    ok = meck:expect(yuzu_grpc_client, unary,
                     fun(_Meta, _Path, _Req, _Def, _Opts) -> Result end).

%% The two shapes of a call that ran out of time: the client's own, and the
%% server's answer when it honoured the grpc-timeout first (DEADLINE_EXCEEDED).
timeouts() ->
    [{error, timeout}, {error, {<<"4">>, <<"Deadline Exceeded">>}, #{}}].

%% The call for the token <<"hold">> blocks until the test sends `go' to the
%% process it reports; every other call answers at once.
mock_hold_first() ->
    Test = self(),
    ok = meck:expect(yuzu_grpc_client, unary,
                     fun(_Meta, _Path, Req, _Def, _Opts) ->
                         case token(Req) of
                             <<"hold">> -> Test ! {held, self()},
                                           receive go -> ok after 10000 -> ok end;
                             _ -> ok
                         end,
                         {ok, #{session_id => <<"s">>}, #{}}
                     end).

rpc_tokens() ->
    [token(Req) || {_, {yuzu_grpc_client, unary, [_, _, Req, _, _]}, _}
                       <- meck:history(yuzu_grpc_client)].

run_callers(N, Fun, Timeout) ->
    Test = self(),
    Pids = [spawn(fun() -> Test ! {result, self(), Fun(I)} end) || I <- lists:seq(1, N)],
    [receive {result, P, R} -> R after Timeout -> {timeout, P} end || P <- Pids].

await_waiting(N) ->
    await_register(fun(#{waiting := W}) -> W >= N end).

%% Wait until the register class of the regulator's snapshot satisfies Pred.
await_register(Pred) ->
    await_register(Pred, erlang:monotonic_time(millisecond) + 5000).

await_register(Pred, Deadline) ->
    #{register := Reg} = yuzu_gw_upstream_regulator:snapshot(),
    case Pred(Reg) of
        true -> ok;
        false ->
            case erlang:monotonic_time(millisecond) > Deadline of
                true -> error({register_snapshot, Reg});
                false -> timer:sleep(5), await_register(Pred, Deadline)
            end
    end.
