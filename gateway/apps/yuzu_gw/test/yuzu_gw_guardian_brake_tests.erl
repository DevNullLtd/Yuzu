%%% @doc The brake on INVALID_ARGUMENT, pure (yuzu_gw_guardian_brake): one symmetric sliding window,
%%% no latch. It is ON while, over the agents that answered in the window, those whose LATEST answer
%%% is INVALID_ARGUMENT are at least the minimum and at least the fraction of all of them. Every
%%% time is an argument.
-module(yuzu_gw_guardian_brake_tests).

-include_lib("eunit/include/eunit.hrl").

-define(W, 60000).

%% The verdicts of Agents' INVALID_ARGUMENT answers, one per agent in order, at Now.
inval(Agents, Now, Mem) ->
    lists:mapfoldl(fun(A, M) -> yuzu_gw_guardian_brake:answer_invalid(A, Now, M) end, Mem, Agents).

deliver(Agents, Now, Mem) ->
    lists:foldl(fun(A, M) -> yuzu_gw_guardian_brake:answer_delivered(A, Now, M) end, Mem, Agents).

on(Now, Mem) -> yuzu_gw_guardian_brake:active(Now, Mem).

ids(Prefix, From, To) -> [{Prefix, I} || I <- lists:seq(From, To)].

new() -> yuzu_gw_guardian_brake:new().

constants_test() ->
    ?assertEqual(3, yuzu_gw_guardian_constants:invalid_burst_agents()),
    ?assertEqual(60000, yuzu_gw_guardian_constants:invalid_burst_ms()),
    ?assertEqual({1, 4}, yuzu_gw_guardian_constants:invalid_burst_fraction()),
    ?assertEqual(3, yuzu_gw_guardian_constants:invalid_returns_per_agent()),
    ?assertEqual(10000, yuzu_gw_guardian_constants:invalid_tracked_max()).

%% Nothing answered: OFF.
a_new_brake_is_off_test() ->
    ?assertNot(on(0, new())).

%% No other agent answered: the three are the whole set, so the third turns it ON, and not before.
three_agents_alone_turn_it_on_test() ->
    {V, M} = inval(ids(a, 1, 3), 0, new()),
    ?assertEqual([rejected, rejected, server_rejecting], V),
    ?assert(on(0, M)).

%% One agent, any number of times, is never a burst.
one_agent_never_turns_it_on_test() ->
    {V, M} = inval(lists:duplicate(10, a), 0, new()),
    ?assertEqual(lists:duplicate(10, rejected), V),
    ?assertNot(on(0, M)).

%% The fraction needs the minimum too: 2 of 2 agents is 100 % and still not a burst.
the_minimum_holds_at_a_full_fraction_test() ->
    {V, M} = inval(ids(a, 1, 2), 0, new()),
    ?assertEqual([rejected, rejected], V),
    ?assertNot(on(0, M)).

%% 3 hostile agents among 20 delivering ones are 3 of 23, under a quarter: never ON, however often
%% they repeat.
a_few_among_many_never_turn_it_on_test() ->
    M0 = deliver(ids(g, 1, 20), 0, new()),
    {V, M1} = inval(ids(b, 1, 3) ++ ids(b, 1, 3) ++ ids(b, 1, 3), 1000, M0),
    ?assertEqual(lists:duplicate(9, rejected), V),
    ?assertNot(on(1000, M1)).

%% Hostile agents that reject continuously while 20 healthy agents deliver: OFF, in every window,
%% and a brake that was ON before the healthy ones delivered goes OFF once enough of them have.
hostile_agents_cannot_hold_it_while_the_healthy_deliver_test() ->
    %% all 23 rejected at first: ON
    {_, M0} = inval(ids(g, 1, 20) ++ ids(b, 1, 3), 0, new()),
    ?assert(on(0, M0)),
    %% healthy agents deliver: from the 18th, rejecting is under a quarter of the 23 answered
    M17 = deliver(ids(g, 1, 17), 100, M0),
    ?assert(on(100, M17)),
    M18 = deliver(ids(g, 18, 18), 100, M17),
    ?assertNot(on(100, M18)),
    %% the three go on rejecting every 10 s and the 20 deliver every 10 s, for five windows
    Final = lists:foldl(fun(T, M) ->
                            {_, Ma} = inval(ids(b, 1, 3), T, M),
                            Mb = deliver(ids(g, 1, 20), T, Ma),
                            ?assertNot(on(T, Mb)),
                            Mb
                        end, M18, [10000 * I || I <- lists:seq(1, 30)]),
    ?assertNot(on(300000, Final)).

%% A real burst across most agents: 20 deliver, then 10 reject: the seventh rejecting agent is the
%% first at a quarter of the 27 answered, and it stays ON while the rejections go on.
a_burst_across_many_stays_on_while_it_lasts_test() ->
    M0 = deliver(ids(g, 1, 20), 0, new()),
    {V, M1} = inval(ids(r, 1, 10), 1000, M0),
    ?assertEqual(lists:duplicate(6, rejected) ++ lists:duplicate(4, server_rejecting), V),
    ?assert(on(1000, M1)),
    %% it goes on for four windows: the rejected agents answer again every 10 s, the others too
    Final = lists:foldl(fun(T, M) ->
                            {_, Ma} = inval(ids(r, 1, 10), T, M),
                            Mb = deliver(ids(g, 1, 20), T, Ma),
                            Mc = element(2, inval(ids(r, 1, 10), T, Mb)),
                            ?assert(on(T, Mc)),
                            Mc
                        end, M1, [1000 + 10000 * I || I <- lists:seq(1, 24)]),
    ?assert(on(250000, Final)).

%% The server recovers: the rejected agents deliver, and it is OFF at once (the latest answer wins) ...
recovery_by_delivery_turns_it_off_test() ->
    {_, M0} = inval(ids(r, 1, 10), 0, new()),
    ?assert(on(0, M0)),
    M1 = deliver(ids(r, 1, 8), 100, M0),
    %% 2 rejecting of 10 answered: under the minimum
    ?assertNot(on(100, M1)).

%% ... and if they fall silent instead it is OFF within a window: an answer is never counted past
%% W, and is counted for at least half of it.
recovery_by_silence_turns_it_off_within_a_window_test() ->
    {_, M0} = inval(ids(r, 1, 10), 0, new()),
    ?assert(on(0, M0)),
    ?assert(on(?W div 2 - 1, M0)),
    ?assertNot(on(?W, M0)),
    ?assertNot(on(10 * ?W, M0)).

%% The latest answer of an agent wins in both directions.
the_latest_answer_wins_test() ->
    {_, M0} = inval(ids(a, 1, 3), 0, new()),
    ?assert(on(0, M0)),
    M1 = deliver([{a, 1}], 10, M0),
    ?assertNot(on(10, M1)),
    {V, M2} = inval([{a, 1}], 20, M1),
    ?assertEqual([server_rejecting], V),
    ?assert(on(20, M2)).

%% The per-agent cap: while ON one agent is returned three times in a row and then lost; the others
%% are unaffected; a delivery resets its count.
the_per_agent_cap_test() ->
    {_, M0} = inval(ids(a, 1, 3), 0, new()),
    %% a1 and a2 were lost before it was ON, a3 was the first return
    {V, M1} = inval([{a, 4}, {a, 4}, {a, 4}, {a, 4}, {a, 4}], 100, M0),
    ?assertEqual([server_rejecting, server_rejecting, server_rejecting, rejected, rejected], V),
    {V2, M2} = inval([{a, 5}, {a, 3}, {a, 3}, {a, 3}], 200, M1),
    ?assertEqual([server_rejecting, server_rejecting, server_rejecting, rejected], V2),
    %% a4 delivers, rejects again: counted from zero
    {V3, _} = inval([{a, 4}], 300, deliver([{a, 4}], 250, M2)),
    ?assertEqual([server_rejecting], V3).

%% A returned count does not outlive its entry: a quiet window forgets it.
the_cap_count_ages_out_with_its_entry_test() ->
    {_, M0} = inval(ids(a, 1, 3), 0, new()),
    {_, M1} = inval([{a, 4}, {a, 4}, {a, 4}, {a, 4}], 100, M0),
    {V, _} = inval(ids(b, 1, 3) ++ [{a, 4}], 5 * ?W, M1),
    ?assertEqual([rejected, rejected, server_rejecting, server_rejecting], V).

%% Entries age out by monotonic time: three agents inside half a window are a burst, three spread
%% over more than a window are not.
the_window_test() ->
    {_, M1} = inval([{a, 1}, {b, 1}], 0, new()),
    {V1, _} = inval([{c, 1}], ?W div 2 - 1, M1),
    ?assertEqual([server_rejecting], V1),
    {V2, _} = inval([{c, 1}], ?W, M1),
    ?assertEqual([rejected], V2),
    %% the first two are an answer old when the third arrives a window later
    {_, N1} = inval([{a, 1}], 0, new()),
    {_, N2} = inval([{b, 1}], ?W - 1, N1),
    {V3, _} = inval([{c, 1}], ?W + 1, N2),
    ?assertEqual([rejected], V3).

%% The map is bounded: far more distinct agents than the maximum leave at most the maximum (and the
%% one being added) held, and the brake still reads the agents that are held.
the_map_is_bounded_test() ->
    Max = yuzu_gw_guardian_constants:invalid_tracked_max(),
    M0 = deliver(ids(g, 1, 3 * Max), 0, new()),
    ?assert(yuzu_gw_guardian_brake:tracked(M0) =< Max + 1),
    {_, M1} = inval(ids(r, 1, 3 * Max), 1, M0),
    ?assert(yuzu_gw_guardian_brake:tracked(M1) =< Max + 1),
    ?assert(on(1, M1)),
    %% an agent already held is updated in place, never counted twice
    N = yuzu_gw_guardian_brake:tracked(M1),
    {_, M2} = inval([{r, 3 * Max}], 2, M1),
    ?assertEqual(N, yuzu_gw_guardian_brake:tracked(M2)).
