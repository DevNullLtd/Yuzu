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
    ?assertEqual(1152, yuzu_gw_guardian_constants:invalid_returns_per_agent()),
    ?assertEqual(3 * yuzu_gw_guardian_constants:tail_entries(),
                 yuzu_gw_guardian_constants:invalid_returns_per_agent()),
    ?assertEqual(250000, yuzu_gw_guardian_constants:invalid_tracked_max()),
    ?assertEqual(4, yuzu_gw_guardian_constants:invalid_returns_tracked_factor()).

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

%% The per-AGENT cap: the frame is the agent's own bytes, so an agent that varies them on every
%% replay gets a fresh report key each time and the per-report cap never bites. While ON, one agent
%% is returned at most `invalid_returns_per_agent' times in all, whatever its frames.
one_agent_varying_its_frames_is_capped_per_agent_test() ->
    Cap = yuzu_gw_guardian_constants:invalid_returns_per_agent(),
    {_, M0} = inval(ids(a, 1, 3), 0, new()),
    Step = fun(I, {Ret, M}) ->
               {V, M1} = inval_report({a, 4}, I, 100 + I, M),   %% a fresh frame every time
               {Ret + case V of server_rejecting -> 1; rejected -> 0 end, M1}
           end,
    {Returned, M1} = lists:foldl(Step, {0, M0}, lists:seq(1, Cap + 500)),
    %% the three that turned it ON returned a1..a3's own count (the third) in their own keys
    ?assertEqual(Cap, Returned),
    {V, _} = inval_report({a, 4}, 999999, 700, M1),
    ?assertEqual(rejected, V),
    %% another agent is counted apart
    {V2, _} = inval_report({a, 5}, 1, 700, M1),
    ?assertEqual(server_rejecting, V2).

%% A delivery (of that report, of any other, or of the agent's whole tail) does not reset the
%% per-agent count: only time ages it out.
a_delivery_does_not_reset_the_per_agent_count_test() ->
    Cap = yuzu_gw_guardian_constants:invalid_returns_per_agent(),
    {_, M0} = inval(ids(a, 1, 3), 0, new()),
    {_, M1} = lists:mapfoldl(fun(I, M) -> inval_report({a, 4}, I, 100 + I, M) end, M0,
                             lists:seq(1, Cap)),
    {V1, M2} = inval_report({a, 4}, Cap + 1, 2000, M1),
    ?assertEqual(rejected, V1),
    %% deliveries of the agent's reports, the very ones it was returned included
    M3 = lists:foldl(fun(I, M) -> deliver_report({a, 4}, I, 2100, M) end, M2, lists:seq(1, 50)),
    %% the burst is still on (the three others reject) and the agent is still at its cap
    {_, M4} = inval(ids(a, 1, 3), 2200, M3),
    {V2, M5} = inval_report({a, 4}, 1, 2300, M4),
    ?assertEqual(rejected, V2),
    {V3, _} = inval_report({a, 4}, Cap + 77, 2400, M5),
    ?assertEqual(rejected, V3).

%% Time ages the per-agent count out, between half an hour and an hour after the last return.
the_per_agent_count_ages_out_test() ->
    Cap = yuzu_gw_guardian_constants:invalid_returns_per_agent(),
    Hour = yuzu_gw_guardian_constants:invalid_return_memory_ms(),
    {_, M0} = inval(ids(a, 1, 3), 0, new()),
    {_, M1} = lists:mapfoldl(fun(I, M) -> inval_report({a, 4}, I, 100 + I, M) end, M0,
                             lists:seq(1, Cap)),
    {V1, _} = inval_report({a, 4}, Cap + 1, Hour div 2 - 1, M1),
    ?assertEqual(rejected, V1),
    %% two hours on, with the burst on again
    T = 2 * Hour,
    {_, M2} = inval(ids(a, 1, 3), T, M1),
    {V2, _} = inval_report({a, 4}, Cap + 2, T + 1, M2),
    ?assertEqual(server_rejecting, V2).

%% The per-agent counts are bounded like the window: a new agent that finds the map full is lost,
%% never returned without a count; an agent already counted goes on. (Max 4; the reports' own
%% counts are cleared by their deliveries, so the report map is not what refuses.)
the_per_agent_counts_are_bounded_test() ->
    M0 = lists:foldl(fun(A, M) -> element(2, inval_report(A, 1, 0, M)) end, new(4),
                     [{a, 1}, {a, 2}, {a, 3}]),
    ?assert(on(0, M0)),
    {Vs, M1} = lists:mapfoldl(fun({A, F}, M) -> inval_report(A, F, 10, M) end, M0,
                              [{{a, 1}, 5}, {{a, 2}, 6}, {{a, 4}, 7}]),
    ?assertEqual([server_rejecting, server_rejecting, server_rejecting], Vs),
    ?assertEqual(4, yuzu_gw_guardian_brake:agent_returns_tracked(M1)),
    M2 = lists:foldl(fun({A, F}, M) -> deliver_report(A, F, 20, M) end, M1,
                     [{{a, 3}, 1}, {{a, 1}, 5}, {{a, 2}, 6}, {{a, 4}, 7}]),
    ?assertEqual(0, yuzu_gw_guardian_brake:returns_tracked(M2)),
    {_, M3} = inval(ids(a, 1, 3), 30, M2),
    {V, M4} = inval_report({a, 9}, 1, 31, M3),
    ?assertEqual(rejected, V),
    ?assertEqual(4, yuzu_gw_guardian_brake:agent_returns_tracked(M4)),
    {V2, _} = inval_report({a, 1}, 3, 32, M4),
    ?assertEqual(server_rejecting, V2).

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

%% A report with no fingerprint (its entry was gone) cannot be counted at all: lost.
an_unfingerprinted_report_is_lost_test() ->
    {_, M0} = inval(ids(a, 1, 3), 0, new(3)),
    {V0, _} = yuzu_gw_guardian_brake:answer_invalid({a, 1}, undefined, 10, M0),
    ?assertEqual(rejected, V0).

%% The report map is sized for REPORTS, a multiple of the agent bound (factor 4: Max 3 holds the
%% counts of 12 reports). When it is FULL a new report is still returned while its AGENT is below
%% its own cap (the per-agent count bounds the loop and is bounded in agents), never lost for the
%% map's sake; a report already counted keeps its own cap. (sec3-1 / G8-5)
a_full_report_map_does_not_lose_a_report_whose_agent_is_below_its_cap_test() ->
    {_, M0} = inval(ids(a, 1, 3), 0, new(3)),
    %% the trip counted one report; fill the map to its 12 with fresh reports of agent {a,1}
    {Vs, M1} = lists:mapfoldl(fun(F, M) -> inval_report({a, 1}, F, 10 + F, M) end, M0, lists:seq(1, 11)),
    ?assertEqual(lists:duplicate(11, server_rejecting), Vs),
    ?assertEqual(12, yuzu_gw_guardian_brake:returns_tracked(M1)),
    %% the map is full: a NEW report of the same agent, and of another, is returned, uncounted
    {V1, M2} = inval_report({a, 1}, 1000, 30, M1),
    ?assertEqual(server_rejecting, V1),
    {V2, M3} = inval_report({a, 2}, 1001, 31, M2),
    ?assertEqual(server_rejecting, V2),
    ?assertEqual(12, yuzu_gw_guardian_brake:returns_tracked(M3)),
    ?assertEqual(3, yuzu_gw_guardian_brake:agent_returns_tracked(M3)),
    %% a report that IS counted keeps its cap of three (it has been returned once in the fill)
    {V4, M4} = inval_report({a, 1}, 1, 40, M3),
    ?assertEqual(server_rejecting, V4),
    {V5, M5} = inval_report({a, 1}, 1, 41, M4),
    ?assertEqual(server_rejecting, V5),
    {V6, _} = inval_report({a, 1}, 1, 42, M5),
    ?assertEqual(rejected, V6).

%% While the report map is full the per-AGENT cap still ends a loop: an agent that varies its frame
%% on every replay is returned at most 1152 times in all and then lost, full map or not.
the_agent_cap_still_bounds_a_loop_when_the_report_map_is_full_test() ->
    {_, M0} = inval(ids(a, 1, 3), 0, new(3)),
    %% fill the map with agent {a,1}'s reports, then go on with fresh ones: all are returned until
    %% the agent's cap (its pre-burst answer was not counted) and the next is lost
    Cap = yuzu_gw_guardian_constants:invalid_returns_per_agent(),
    {Vs, M1} = lists:mapfoldl(fun(F, M) -> inval_report({a, 1}, F, 10, M) end, M0,
                              lists:seq(1, Cap)),
    ?assertEqual(lists:duplicate(Cap, server_rejecting), Vs),
    ?assertEqual(12, yuzu_gw_guardian_brake:returns_tracked(M1)),
    {V, _} = inval_report({a, 1}, Cap + 1, 11, M1),
    ?assertEqual(rejected, V).

%% THE PROBE (g8sec/probe2): a real fleet-wide fault at the default size. 20000 honest agents, 14
%% reports each (280000 distinct reports, more than the agent bound of 250000), every one answered
%% INVALID_ARGUMENT within a half hour. Nothing is lost until an agent reaches its own cap (1152, so
%% never here) except the two answers that came before the burst was ON.
a_fleet_wide_fault_loses_no_report_until_an_agent_reaches_its_cap_test_() ->
    {timeout, 120, fun() ->
        Answers = [{A, F} || F <- lists:seq(1, 14), A <- lists:seq(1, 20000)],
        {Counts, M} = lists:foldl(
            fun({A, F}, {Cnt, Acc}) ->
                {R, Acc2} = yuzu_gw_guardian_brake:answer_invalid({a, A}, F, 1000 + (A rem 50), Acc),
                {maps:update_with(R, fun(X) -> X + 1 end, 1, Cnt), Acc2}
            end, {#{}, new()}, Answers),
        ?assertEqual(#{rejected => 2, server_rejecting => 279998}, Counts),
        ?assertEqual(279998, yuzu_gw_guardian_brake:returns_tracked(M)),
        ?assertEqual(20000, yuzu_gw_guardian_brake:agent_returns_tracked(M)),
        ?assert(on(2000, M))
    end}.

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
    %% a NEW delivery evicts a delivered entry (its own kind), so nothing more is unrecorded
    M2 = deliver([{new, 1}], 2, M1),
    ?assertEqual(#{rejected => 1000, delivered => 0}, yuzu_gw_guardian_brake:unrecorded(M2)),
    ?assertEqual(100, yuzu_gw_guardian_brake:tracked(M2)).

%% THE SYMMETRY: a full window of 30 rejecting and 70 delivered agents is ON. A flood of NEW
%% delivered identities cannot turn it OFF: each may evict only a delivered entry of its own kind, so
%% the rejecting agents stay (30 of 100) however many deliver.
a_flood_of_delivered_identities_cannot_turn_it_off_test() ->
    {_, M0} = inval(ids(r, 1, 30), 0, new(100)),
    M1 = deliver(ids(g, 1, 70), 1, M0),
    ?assertEqual(100, yuzu_gw_guardian_brake:tracked(M1)),
    ?assert(on(1, M1)),
    M2 = deliver(ids(f, 1, 5000), 2, M1),
    ?assert(on(2, M2)),
    ?assertEqual(100, yuzu_gw_guardian_brake:tracked(M2)),
    {RC, RP} = maps:get(rej, M2),
    ?assertEqual(30, map_size(RC) + map_size(RP)),
    ?assertEqual(#{rejected => 0, delivered => 0}, yuzu_gw_guardian_brake:unrecorded(M2)).

%% A full window with NO delivered entry to evict: a new delivered identity is not recorded and is
%% counted, and the brake stays ON.
a_flood_of_delivered_into_an_all_rejected_window_is_unrecorded_test() ->
    {_, M0} = inval(ids(r, 1, 100), 0, new(100)),
    ?assert(on(0, M0)),
    M1 = deliver(ids(f, 1, 500), 1, M0),
    ?assert(on(1, M1)),
    ?assertEqual(100, yuzu_gw_guardian_brake:tracked(M1)),
    ?assertEqual(#{rejected => 0, delivered => 500}, yuzu_gw_guardian_brake:unrecorded(M1)),
    %% an agent that IS held and delivers is recorded, as ever: the latest answer of that agent wins
    M2 = deliver([{r, 1}], 2, M1),
    {DC, DP} = maps:get(del, M2),
    ?assertEqual(1, map_size(DC) + map_size(DP)).

%% The delivered entry evicted is the oldest: the older generation goes first.
a_delivered_eviction_takes_the_older_generation_first_test() ->
    M0 = deliver(ids(old, 1, 3), 0, new(6)),
    M1 = deliver(ids(new, 1, 3), ?W div 2, M0),
    ?assertEqual(6, yuzu_gw_guardian_brake:tracked(M1)),
    M2 = deliver([{fresh, 1}], ?W div 2 + 1, M1),
    {DC, DP} = maps:get(del, M2),
    ?assert(maps:is_key({fresh, 1}, DC)),
    ?assertEqual(6, map_size(DC) + map_size(DP)),
    ?assertEqual(2, map_size(DP)),
    ?assertEqual(4, map_size(DC)).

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
