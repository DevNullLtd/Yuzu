%%% @doc The brake on INVALID_ARGUMENT, pure (yuzu_gw_guardian_brake): one symmetric sliding window,
%%% no latch. It is ON while, over the agents that answered in the window, those whose LATEST answer
%%% is INVALID_ARGUMENT are at least the minimum and at least the fraction of all of them. Every
%%% time is an argument.
-module(yuzu_gw_guardian_brake_tests).

-include_lib("eunit/include/eunit.hrl").

-define(W, 60000).

%% The verdicts of Agents' INVALID_ARGUMENT answers, one per agent in order, at Now.
%% (each answer is a different report: a fresh fingerprint)
inval(Agents, Now, Mem) ->
    lists:mapfoldl(fun(A, M) -> yuzu_gw_guardian_brake:answer_invalid(A, fp(), Now, M) end, Mem, Agents).

deliver(Agents, Now, Mem) ->
    lists:foldl(fun(A, M) -> yuzu_gw_guardian_brake:answer_delivered(A, fp(), Now, M) end, Mem, Agents).

fp() -> erlang:unique_integer([positive]).

%% The same report, again.
inval_report(Agent, Fp, Now, Mem) -> yuzu_gw_guardian_brake:answer_invalid(Agent, Fp, Now, Mem).
deliver_report(Agent, Fp, Now, Mem) -> yuzu_gw_guardian_brake:answer_delivered(Agent, Fp, Now, Mem).

on(Now, Mem) -> yuzu_gw_guardian_brake:active(Now, Mem).

ids(Prefix, From, To) -> [{Prefix, I} || I <- lists:seq(From, To)].

new() -> yuzu_gw_guardian_brake:new().
new(Max) -> yuzu_gw_guardian_brake:new(Max).

constants_test() ->
    ?assertEqual(3, yuzu_gw_guardian_constants:invalid_burst_agents()),
    ?assertEqual(60000, yuzu_gw_guardian_constants:invalid_burst_ms()),
    ?assertEqual({1, 4}, yuzu_gw_guardian_constants:invalid_burst_fraction()),
    ?assertEqual(3, yuzu_gw_guardian_constants:invalid_returns_per_report()),
    ?assertEqual(3600000, yuzu_gw_guardian_constants:invalid_return_memory_ms()),
    ?assertEqual(250000, yuzu_gw_guardian_constants:invalid_tracked_max()).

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

%% The per-REPORT cap: while ON one report is returned three times and the fourth is lost; another
%% report of the same agent, and the same fingerprint of another agent, are counted apart.
the_per_report_cap_test() ->
    {_, M0} = inval(ids(a, 1, 3), 0, new()),
    {V, M1} = lists:mapfoldl(fun(T, M) -> inval_report({a, 4}, 7, T, M) end, M0, [100, 200, 300, 400, 500]),
    ?assertEqual([server_rejecting, server_rejecting, server_rejecting, rejected, rejected], V),
    %% another report of a4, and report 7 of another agent: their own counts
    {V2, _} = lists:mapfoldl(fun({A, F}, M) -> inval_report(A, F, 600, M) end, M1, [{{a, 4}, 8}, {{a, 5}, 7}]),
    ?assertEqual([server_rejecting, server_rejecting], V2).

%% Nothing in the answer window resets a report's count: one agent alternating a delivery of other
%% reports with the rejected one cannot loop it past the cap, and neither can its rejection answers
%% flipping the agent in and out of the window.
alternating_answers_cannot_loop_a_report_test() ->
    {_, M0} = inval(ids(a, 1, 3), 0, new()),
    Step = fun(T, {Acc, M}) ->
               {V, M1} = inval_report({a, 4}, 7, T, M),
               M2 = deliver_report({a, 4}, 1000 + T, T + 1, M1),   %% another report delivered
               {Acc ++ [V], M2}
           end,
    {Verdicts, _} = lists:foldl(Step, {[], M0}, [100, 200, 300, 400, 500, 600]),
    ?assertEqual([server_rejecting, server_rejecting, server_rejecting, rejected, rejected, rejected],
                 Verdicts).

%% Only that report being delivered clears its count.
the_report_delivered_clears_its_count_test() ->
    {_, M0} = inval(ids(a, 1, 3), 0, new()),
    {_, M1} = lists:mapfoldl(fun(T, M) -> inval_report({a, 4}, 7, T, M) end, M0, [100, 200, 300]),
    {V1, M2} = inval_report({a, 4}, 7, 400, M1),
    ?assertEqual(rejected, V1),
    M3 = deliver_report({a, 4}, 7, 500, M2),
    {V2, _} = inval_report({a, 4}, 7, 600, M3),
    ?assertEqual(server_rejecting, V2).

%% A count is kept for an hour without the report: then it starts again, so a report is returned
%% at most three times an hour.
a_count_ages_out_test() ->
    {_, M0} = inval(ids(a, 1, 3), 0, new()),
    {_, M1} = lists:mapfoldl(fun(T, M) -> inval_report({a, 4}, 7, T, M) end, M0, [100, 200, 300]),
    {V, _} = inval_report({a, 4}, 7, 2 * 3600000, M1),
    %% an hour or two on, the window has forgotten the burst too: one rejection alone is lost
    ?assertEqual(rejected, V),
    {_, M2} = inval(ids(b, 1, 3), 2 * 3600000 + 1, M1),
    {V2, _} = inval_report({a, 4}, 7, 2 * 3600000 + 2, M2),
    ?assertEqual(server_rejecting, V2).

%% A report that cannot be counted (no fingerprint, or the count map full) is lost, never returned
%% without a count; the counts of known reports go on.
an_uncountable_report_is_lost_test() ->
    {_, M0} = inval(ids(a, 1, 3), 0, new(3)),
    {V0, _} = yuzu_gw_guardian_brake:answer_invalid({a, 1}, undefined, 10, M0),
    ?assertEqual(rejected, V0),
    %% three reports' counts fit, and the trip itself counted one: two more
    {Vs, M1} = lists:mapfoldl(fun(F, M) -> inval_report({a, 1}, F, 10 + F, M) end, M0, [1, 2]),
    ?assertEqual([server_rejecting, server_rejecting], Vs),
    {V3, M2} = inval_report({a, 1}, 4, 20, M1),
    ?assertEqual(rejected, V3),
    {V4, _} = inval_report({a, 1}, 1, 21, M2),
    ?assertEqual(server_rejecting, V4),
    ?assertEqual(3, yuzu_gw_guardian_brake:returns_tracked(M2)).

%% THE WINDOW IS FULL (Max 100) OF DELIVERED ANSWERS: a flood of new rejecting identities cannot be
%% recorded (no rejected entry to evict, no delivered one is ever evicted), so it cannot turn the
%% brake ON, and each unrecorded answer is counted.
a_flood_into_a_full_window_cannot_turn_it_on_test() ->
    M0 = deliver(ids(g, 1, 100), 0, new(100)),
    {V, M1} = inval(ids(f, 1, 1000), 1, M0),
    ?assertEqual(lists:duplicate(1000, rejected), V),
    ?assertNot(on(1, M1)),
    ?assertEqual(100, yuzu_gw_guardian_brake:tracked(M1)),
    ?assertEqual(#{rejected => 1000, delivered => 0}, yuzu_gw_guardian_brake:unrecorded(M1)),
    {DC1, DP1} = maps:get(del, M1),
    ?assertEqual(100, map_size(DC1) + map_size(DP1)),
    %% a NEW delivery is not recorded either, and is counted
    M2 = deliver([{new, 1}], 2, M1),
    ?assertEqual(#{rejected => 1000, delivered => 1}, yuzu_gw_guardian_brake:unrecorded(M2)).

%% With some rejected entries in a full window the flood evicts them, oldest generation first, and
%% still never a delivered one: the rejecting count cannot pass what was there.
a_flood_evicts_only_rejected_entries_test() ->
    M0 = deliver(ids(g, 1, 90), 0, new(100)),
    {_, M1} = inval(ids(r, 1, 10), 1, M0),
    ?assertNot(on(1, M1)),
    {_, M2} = inval(ids(f, 1, 500), 2, M1),
    ?assertNot(on(2, M2)),
    ?assertEqual(100, yuzu_gw_guardian_brake:tracked(M2)),
    {DC, DP} = maps:get(del, M2),
    ?assertEqual(90, map_size(DC) + map_size(DP)),
    ?assertEqual(#{rejected => 0, delivered => 0}, yuzu_gw_guardian_brake:unrecorded(M2)).

%% The older generation of rejected entries goes first.
eviction_takes_the_older_generation_first_test() ->
    {_, M0} = inval(ids(old, 1, 3), 0, new(6)),
    %% a generation on: those three are the previous one
    {_, M1} = inval(ids(new, 1, 3), ?W div 2, M0),
    ?assertEqual(6, yuzu_gw_guardian_brake:tracked(M1)),
    {_, M2} = inval([{fresh, 1}], ?W div 2 + 1, M1),
    {RC, RP} = maps:get(rej, M2),
    ?assert(maps:is_key({fresh, 1}, RC)),
    ?assertEqual(6, map_size(RC) + map_size(RP)),
    ?assertEqual(2, map_size(RP)),
    ?assertEqual(4, map_size(RC)).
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


%% The window is bounded however many agents answer, with the rejected ones evicted for room.
the_window_is_bounded_test() ->
    M0 = deliver(ids(g, 1, 50), 0, new(100)),
    {_, M1} = inval(ids(r, 1, 5000), 1, M0),
    ?assert(yuzu_gw_guardian_brake:tracked(M1) =< 100),
    %% an agent already held is updated in place, never counted twice
    N = yuzu_gw_guardian_brake:tracked(M1),
    {_, M2} = inval([{g, 1}], 2, M1),
    ?assertEqual(N, yuzu_gw_guardian_brake:tracked(M2)).
