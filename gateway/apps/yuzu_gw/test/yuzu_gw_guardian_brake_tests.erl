%%% @doc The brake on INVALID_ARGUMENT, pure (yuzu_gw_guardian_brake): the trip rule (a minimum
%%% of distinct agents AND a fraction of the agents answered in the window), the release by a
%%% delivery, the per-agent cap on returns and the memory's bounds. Every time is an argument.
-module(yuzu_gw_guardian_brake_tests).

-include_lib("eunit/include/eunit.hrl").

-define(W, 60000).

%% The verdicts of Agents' INVALID_ARGUMENT answers, one per agent in order, at Now.
inval(Agents, Now, Mem) ->
    lists:mapfoldl(fun(A, M) -> yuzu_gw_guardian_brake:answer_invalid(A, Now, M) end, Mem, Agents).

deliver(Agents, Now, Mem) ->
    lists:foldl(fun(A, M) -> yuzu_gw_guardian_brake:answer_delivered(A, Now, M) end, Mem, Agents).

ids(Prefix, From, To) -> [{Prefix, I} || I <- lists:seq(From, To)].

constants_test() ->
    ?assertEqual(3, yuzu_gw_guardian_constants:invalid_burst_agents()),
    ?assertEqual(60000, yuzu_gw_guardian_constants:invalid_burst_ms()),
    ?assertEqual({1, 4}, yuzu_gw_guardian_constants:invalid_burst_fraction()),
    ?assertEqual(3, yuzu_gw_guardian_constants:invalid_returns_per_agent()),
    ?assertEqual(10000, yuzu_gw_guardian_constants:invalid_tracked_max()).

%% No other agent active: the three are the whole set, so the third trips it, and not before.
three_agents_alone_trip_it_test() ->
    {V, M} = inval(ids(a, 1, 3), 0, yuzu_gw_guardian_brake:new()),
    ?assertEqual([rejected, rejected, server_rejecting], V),
    ?assert(yuzu_gw_guardian_brake:latched(M)).

%% One agent, any number of times, is never a burst.
one_agent_never_trips_test() ->
    {V, M} = inval(lists:duplicate(10, a), 0, yuzu_gw_guardian_brake:new()),
    ?assertEqual(lists:duplicate(10, rejected), V),
    ?assertNot(yuzu_gw_guardian_brake:latched(M)).

%% (a) three bad agents among twenty delivering ones are 3 of 23, under a quarter: none trips,
%% however often they repeat.
a_few_among_many_never_trip_test() ->
    M0 = deliver(ids(g, 1, 20), 0, yuzu_gw_guardian_brake:new()),
    {V, M1} = inval(ids(b, 1, 3) ++ ids(b, 1, 3) ++ ids(b, 1, 3), 1000, M0),
    ?assertEqual(lists:duplicate(9, rejected), V),
    ?assertNot(yuzu_gw_guardian_brake:latched(M1)).

%% (a) a real burst across most agents trips it: with 20 delivering and the server then rejecting,
%% the seventh distinct rejecting agent is the first at a quarter of the 27 answered (7 * 4 >= 27).
a_burst_across_many_trips_test() ->
    M0 = deliver(ids(g, 1, 20), 0, yuzu_gw_guardian_brake:new()),
    {V, M1} = inval(ids(r, 1, 10), 1000, M0),
    ?assertEqual(lists:duplicate(6, rejected) ++ lists:duplicate(4, server_rejecting), V),
    ?assert(yuzu_gw_guardian_brake:latched(M1)).

%% The fraction needs the minimum too: 2 of 2 active agents is 100 % and still not a burst.
the_minimum_holds_at_a_full_fraction_test() ->
    {V, M} = inval(ids(a, 1, 2), 0, yuzu_gw_guardian_brake:new()),
    ?assertEqual([rejected, rejected], V),
    ?assertNot(yuzu_gw_guardian_brake:latched(M)).

%% (b) any delivery releases it; the agents that tripped it are not new agents when they answer
%% again, and three new ones trip it once more.
a_delivery_releases_and_the_same_agents_do_not_relatch_test() ->
    {_, M0} = inval(ids(a, 1, 3), 0, yuzu_gw_guardian_brake:new()),
    ?assert(yuzu_gw_guardian_brake:latched(M0)),
    M1 = yuzu_gw_guardian_brake:answer_delivered(z, 1000, M0),
    ?assertNot(yuzu_gw_guardian_brake:latched(M1)),
    {V1, M2} = inval(ids(a, 1, 3), 2000, M1),
    ?assertEqual([rejected, rejected, rejected], V1),
    ?assertNot(yuzu_gw_guardian_brake:latched(M2)),
    %% three others: 3 of the 7 agents answered (a1 a2 a3 z b1 b2 b3), over the quarter
    {V2, M3} = inval(ids(b, 1, 3), 3000, M2),
    ?assertEqual([rejected, rejected, server_rejecting], V2),
    ?assert(yuzu_gw_guardian_brake:latched(M3)).

%% A delivery while it is not tripped changes nothing about the count of rejecting agents.
a_delivery_when_idle_keeps_the_count_test() ->
    {_, M0} = inval(ids(a, 1, 2), 0, yuzu_gw_guardian_brake:new()),
    M1 = yuzu_gw_guardian_brake:answer_delivered(z, 500, M0),
    %% 3 rejecting of 4 answered
    {V, _} = inval(ids(a, 3, 3), 1000, M1),
    ?assertEqual([server_rejecting], V).

%% (c) while it holds, one agent is returned three times and then lost; another agent is not
%% affected, and the cap holds for any number of further reports.
the_per_agent_cap_test() ->
    {_, M0} = inval(ids(a, 1, 3), 0, yuzu_gw_guardian_brake:new()),
    %% a1 and a2 were lost before the trip, a3 was the first return
    {V, M1} = inval([{a, 4}, {a, 4}, {a, 4}, {a, 4}, {a, 4}], 100, M0),
    ?assertEqual([server_rejecting, server_rejecting, server_rejecting, rejected, rejected], V),
    {V2, _} = inval([{a, 5}, {a, 3}, {a, 3}, {a, 3}], 200, M1),
    ?assertEqual([server_rejecting, server_rejecting, server_rejecting, rejected], V2).

%% A release clears the per-agent counts: the next burst starts again at zero.
a_release_clears_the_counts_test() ->
    {_, M0} = inval(ids(a, 1, 3), 0, yuzu_gw_guardian_brake:new()),
    {_, M1} = inval(lists:duplicate(5, {a, 4}), 10, M0),
    M2 = yuzu_gw_guardian_brake:answer_delivered(z, 20, M1),
    {_, M3} = inval(ids(c, 1, 3), 30, M2),
    ?assert(yuzu_gw_guardian_brake:latched(M3)),
    {V, _} = inval([{a, 4}], 40, M3),
    ?assertEqual([server_rejecting], V).

%% The window is kept in two generations of one window each, so evidence counts for between one
%% and two windows and an answer is never older than two: three agents inside that trip it,
%% three spread over more than two windows do not.
the_window_test() ->
    New = yuzu_gw_guardian_brake:new(),
    %% one generation, then the next one: still within two windows of each other
    {V1, M1} = inval([{a, 1}, {b, 1}, {c, 1}], 0, New),
    ?assertEqual([rejected, rejected, server_rejecting], V1),
    ?assert(yuzu_gw_guardian_brake:latched(M1)),
    {_, N1} = inval([{a, 1}], 0, New),
    {_, N2} = inval([{b, 1}], 59999, N1),
    {V2, N3} = inval([{c, 1}], 60000, N2),
    ?assertEqual([server_rejecting], V2),
    ?assert(yuzu_gw_guardian_brake:latched(N3)),
    %% the first of three is two windows old when the third arrives
    {_, P1} = inval([{a, 1}], 0, New),
    {_, P2} = inval([{b, 1}], 70000, P1),
    {V3, P3} = inval([{c, 1}], 130000, P2),
    ?assertEqual([rejected], V3),
    ?assertNot(yuzu_gw_guardian_brake:latched(P3)),
    %% a long silence forgets everything
    {_, Q1} = inval([{a, 1}, {b, 1}], 0, New),
    {V4, Q2} = inval([{c, 1}], 2 * ?W, Q1),
    ?assertEqual([rejected], V4),
    ?assertNot(yuzu_gw_guardian_brake:latched(Q2)).

%% The brake stays latched across windows: only a delivery releases it.
a_latch_outlives_the_window_test() ->
    {_, M0} = inval(ids(a, 1, 3), 0, yuzu_gw_guardian_brake:new()),
    {V, M1} = inval([{n, 1}], 10 * ?W, M0),
    ?assertEqual([server_rejecting], V),
    ?assert(yuzu_gw_guardian_brake:latched(M1)).

%% The per-agent counts are bounded: past the tracked maximum, a new agent's report is lost, the
%% agents already counted keep their three.
the_tracked_agents_are_bounded_test() ->
    Max = yuzu_gw_guardian_constants:invalid_tracked_max(),
    {_, M0} = inval(ids(a, 1, 3), 0, yuzu_gw_guardian_brake:new()),
    {V, M1} = inval(ids(t, 1, Max), 1, M0),
    ?assertEqual(Max - 1, length([x || server_rejecting <- V])),
    {V2, _} = inval([{late, 1}, {t, 5}], 2, M1),
    ?assertEqual([rejected, server_rejecting], V2).
