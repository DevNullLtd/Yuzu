%%% @doc The brake on INVALID_ARGUMENT, pure (yuzu_gw_guardian_brake): turned ON by one symmetric
%%% sliding window (the rejecting agents are at least the minimum and at least the fraction of the
%%% agents that answered), then a LATCH that stays ON until deliveries of TWO DISTINCT agents show the
%%% server accepts what it rejected (reports the brake returned are delivered), or the brake has been ON
%%% an hour with fewer than the minimum of agents returned (and two agents deliver). The per-report cap is paused while ON; the per-agent cap
%%% bounds a loop. Every time is an argument.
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

%% Two distinct agents' deliveries at Now: the evidence that releases the brake.
deliver_two(A1, F1, A2, F2, Now, Mem) ->
    deliver_report(A2, F2, Now, deliver_report(A1, F1, Now, Mem)).

ids(Prefix, From, To) -> [{Prefix, I} || I <- lists:seq(From, To)].

new() -> yuzu_gw_guardian_brake:new().
new(Max) -> yuzu_gw_guardian_brake:new(Max).

constants_test() ->
    ?assertEqual(3, yuzu_gw_guardian_constants:invalid_burst_agents()),
    ?assertEqual(60000, yuzu_gw_guardian_constants:invalid_burst_ms()),
    ?assertEqual({1, 4}, yuzu_gw_guardian_constants:invalid_burst_fraction()),
    ?assertEqual(3, yuzu_gw_guardian_constants:invalid_returns_per_report()),
    ?assertEqual(3600000, yuzu_gw_guardian_constants:invalid_return_memory_ms()),
    ?assertEqual(300000, yuzu_gw_guardian_constants:invalid_release_vote_ms()),
    ?assertEqual(1152, yuzu_gw_guardian_constants:invalid_returns_per_agent()),
    ?assertEqual(3 * yuzu_gw_guardian_constants:tail_entries(),
                 yuzu_gw_guardian_constants:invalid_returns_per_agent()),
    ?assertEqual(250000, yuzu_gw_guardian_constants:invalid_tracked_max()),
    ?assertEqual(150, yuzu_gw_guardian_constants:invalid_entry_bytes()),
    ?assertEqual(8, yuzu_gw_guardian_constants:invalid_budget_share()),
    ?assertNot(erlang:function_exported(yuzu_gw_guardian_constants, invalid_returns_tracked_factor, 0)).

%% ONE bound for the three maps, from the hold's own limits: the larger of the default and the hold's
%% entry cap, clamped so that one map costs at most an eighth of the hold's bytes at 150 B an entry.
the_bound_follows_the_hold_and_is_clamped_to_its_bytes_test() ->
    MiB = 1048576,
    B = fun(Entries, Bytes) -> yuzu_gw_guardian_brake:bound(Entries, Bytes) end,
    %% the defaults (250000 entries, 256 MiB): the byte clamp decides, 223,696, not 250,000
    ?assertEqual(223696, B(250000, 256 * MiB)),
    ?assertEqual(256 * MiB div 1200, B(250000, 256 * MiB)),
    %% the three maps full cost three eighths of the hold's bytes, never more
    ?assert(3 * 150 * B(250000, 256 * MiB) =< 256 * MiB * 3 div 8),
    %% a hold larger than the default (1,000,000 entries, 1 GiB) holds an answer of more agents
    ?assertEqual(894784, B(1000000, 1024 * MiB)),
    ?assert(B(1000000, 1024 * MiB) > yuzu_gw_guardian_constants:invalid_tracked_max()),
    %% the entry cap decides while the bytes allow it: 400,000 entries in 1 GiB
    ?assertEqual(400000, B(400000, 1024 * MiB)),
    %% a small byte budget (the 8 MiB floor) clamps below the default
    ?assertEqual(8 * MiB div 1200, B(1000, 8 * MiB)),
    ?assertEqual(1, B(1, 1)).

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

%% The turn-on fraction at its boundary: exactly a quarter of the agents answered (3 of 12) is ON, one
%% below (3 of 13) is not.
the_fraction_boundary_test() ->
    {_, On} = inval(ids(r, 1, 3), 1, deliver(ids(g, 1, 9), 0, new())),
    ?assertEqual(12, yuzu_gw_guardian_brake:tracked(On)),
    ?assert(on(1, On)),
    {V, Off} = inval(ids(r, 1, 3), 1, deliver(ids(g, 1, 10), 0, new())),
    ?assertEqual(13, yuzu_gw_guardian_brake:tracked(Off)),
    ?assertEqual([rejected, rejected, rejected], V),
    ?assertNot(on(1, Off)).

%% A hostile QUARTER of the agents that answer can turn it ON and keep it ON, whatever the healthy
%% ones deliver: the accepted residual (replays stay paused for the gateway, a delay and not a loss).
%% Nothing here is lost: when a real fault then rejects honest reports they are returned, and no
%% report is lost until an agent reaches its own cap.
a_hostile_quarter_can_hold_it_on_but_loses_no_honest_report_test() ->
    %% 3 hostile among 9 healthy: exactly a quarter
    M0 = deliver(ids(g, 1, 9), 0, new()),
    {_, M1} = inval(ids(h, 1, 3), 1, M0),
    ?assert(on(1, M1)),
    %% the hostile go on being returned every 10 s for two hours while every healthy agent delivers
    %% report after report: none of those deliveries is a returned report, so none releases it
    Final = lists:foldl(fun(T, M) ->
                            {_, Ma} = inval(ids(h, 1, 3), T, M),
                            Mb = deliver(ids(g, 1, 9), T, Ma),
                            ?assert(on(T, Mb)),
                            Mb
                        end, M1, [10000 * I || I <- lists:seq(1, 720)]),
    ?assert(on(7200000, Final)),
    %% a server fault now rejects honest reports: all are returned, none lost
    {V, _} = inval(ids(g, 1, 9), 7200001, Final),
    ?assertEqual(lists:duplicate(9, server_rejecting), V).

%% A burst across most agents stays ON while the rejections go on (and the healthy deliver).
a_burst_across_many_stays_on_while_it_lasts_test() ->
    M0 = deliver(ids(g, 1, 20), 0, new()),
    {V, M1} = inval(ids(r, 1, 10), 1000, M0),
    ?assertEqual(lists:duplicate(6, rejected) ++ lists:duplicate(4, server_rejecting), V),
    ?assert(on(1000, M1)),
    Final = lists:foldl(fun(T, M) ->
                            {_, Ma} = inval(ids(r, 1, 10), T, M),
                            Mb = deliver(ids(g, 1, 20), T, Ma),
                            Mc = element(2, inval(ids(r, 1, 10), T, Mb)),
                            ?assert(on(T, Mc)),
                            Mc
                        end, M1, [1000 + 10000 * I || I <- lists:seq(1, 24)]),
    ?assert(on(250000, Final)).

%% PARTIAL FAULT: other reports still deliver (a quarter of the agents rejected, the rest healthy).
%% Their deliveries are not a returned report, so they cannot release it and it cannot flap: every
%% rejected report, for as long as it lasts, is returned and not one is lost.
a_partial_fault_with_healthy_deliveries_does_not_flap_test() ->
    M0 = deliver(ids(g, 1, 20), 0, new()),
    {V0, M1} = inval(ids(r, 1, 10), 1, M0),
    ?assertEqual(4, length([x || server_rejecting <- V0])),
    ?assert(on(1, M1)),
    {Lost, Final} = lists:foldl(
        fun(T, {L, M}) ->
            Mb = deliver(ids(g, 1, 20), T, M),
            {V, Mc} = inval(ids(r, 1, 10), T + 1, Mb),
            ?assert(on(T + 1, Mc)),
            {L + length([x || rejected <- V]), Mc}
        end, {0, M1}, [20000 * I || I <- lists:seq(1, 200)]),
    ?assertEqual(0, Lost),
    ?assert(on(4100000, Final)).

%% UP3-1 (the probe p3d): a LASTING fault with only the replay gate's probe traffic (one agent per
%% 30 s, a different one each time, a different report each time) after the answers that turned it
%% ON have left the window. The old window-only brake switched itself off a minute later. It stays
%% ON for six hours and loses nothing: 720 probes, every one returned.
a_lasting_fault_with_only_probe_traffic_stays_on_and_loses_nothing_test() ->
    {_, M0} = inval(ids(h, 1, 30), 1000, new()),
    ?assert(on(1000, M0)),
    {Verdicts, Final} = lists:foldl(
        fun(K, {Acc, M}) ->
            T = 1000 + K * 30000,
            {[V], M1} = inval([{probe, K}], T, M),
            ?assert(on(T, M1)),
            {[V | Acc], M1}
        end, {[], M0}, lists:seq(1, 720)),
    ?assertEqual(lists:duplicate(720, server_rejecting), Verdicts),
    ?assert(on(1000 + 720 * 30000, Final)).

%% The probe is one agent when only one agent is owed: that agent's own cap ends the loop (1152
%% returns), and nothing before it. A hostile agent cannot loop for ever, and the cap is the only
%% thing that ends it.
the_per_agent_cap_still_ends_a_hostile_loop_while_on_test() ->
    Cap = yuzu_gw_guardian_constants:invalid_returns_per_agent(),
    {_, M0} = inval(ids(h, 1, 3), 0, new()),
    {Verdicts, M1} = lists:mapfoldl(fun(K, M) -> inval_report({lone, 1}, K, 30000 * K, M) end, M0,
                                    lists:seq(1, Cap + 20)),
    ?assertEqual(Cap, length([x || server_rejecting <- Verdicts])),
    ?assertEqual(lists:duplicate(20, rejected), lists:nthtail(Cap, Verdicts)),
    %% still ON, and an honest agent is returned as ever
    ?assert(on(30000 * (Cap + 20), M1)),
    {V, _} = inval_report({honest, 1}, 1, 30000 * (Cap + 21), M1),
    ?assertEqual(server_rejecting, V).

%% The per-REPORT cap of three is PAUSED while ON: one report is returned again and again, as the
%% replay gate's probe asks for it, and is lost only through its agent's cap.
the_per_report_cap_is_paused_while_on_test() ->
    {_, M0} = inval(ids(a, 1, 3), 0, new()),
    {V, M1} = lists:mapfoldl(fun(T, M) -> inval_report({a, 4}, 7, T, M) end, M0, lists:seq(100, 1000, 100)),
    ?assertEqual(lists:duplicate(10, server_rejecting), V),
    %% every return is counted against the AGENT, none against the report: the keys are the report
    %% that turned it ON and this one
    ?assertEqual(2, yuzu_gw_guardian_brake:returns_tracked(M1)),
    ?assertEqual(2, yuzu_gw_guardian_brake:agent_returns_tracked(M1)).

%% THE RELEASE, rule 1: ONE accepted replay turns it OFF: the delivery of a report the brake had
%% returned. At once, with a whole crowd still in the window, and nothing older than that delivery can
%% turn it ON again: it takes three agents rejecting AFTER it.
two_accepted_replays_turn_it_off_even_in_a_crowd_test() ->
    {_, M0} = inval(ids(r, 1, 10), 0, new()),
    ?assert(on(0, M0)),
    {server_rejecting, M1} = inval_report({r, 1}, 777, 100, M0),
    {server_rejecting, M1b} = inval_report({r, 2}, 778, 101, M1),
    %% the same frames, delivered by the replays: the first is a vote, the second agent's releases
    M2 = deliver_report({r, 1}, 777, 200, M1b),
    ?assert(on(200, M2)),
    M2b = deliver_report({r, 2}, 778, 230, M2),
    ?assertNot(on(230, M2b)),
    %% the other nine rejected a few seconds ago, and a new rejection finds the window empty of them
    {V1, M3} = inval([{s, 1}], 300, M2b),
    ?assertEqual([rejected], V1),
    ?assertNot(on(300, M3)),
    %% it takes three agents AFTER the release to turn it ON again
    {V2, M4} = inval([{s, 2}, {s, 3}], 400, M3),
    ?assertEqual([rejected, server_rejecting], V2),
    ?assert(on(400, M4)).

%% A delivery of a report the brake did NOT return releases nothing while the crowd is held: not
%% another agent's frame (the key is the agent and the frame), not the same frame of another agent,
%% not a report with no fingerprint.
only_a_returned_report_delivered_releases_it_test() ->
    {_, M0} = inval(ids(r, 1, 10), 0, new()),
    {server_rejecting, M1a} = inval_report({r, 1}, 777, 100, M0),
    {server_rejecting, M1} = inval_report({r, 2}, 555, 101, M1a),
    %% two agents deliver reports that are NOT the ones returned (another frame, another agent's
    %% key, no frame, an agent never returned): no evidence, however many
    [?assert(on(200, deliver_two(A1, F1, A2, F2, 200, M1)))
     || {A1, F1, A2, F2} <- [{{r, 1}, 778, {r, 2}, 556}, {{r, 1}, 555, {r, 2}, 777},
                              {{r, 1}, undefined, {r, 2}, undefined}, {{q, 1}, 777, {q, 2}, 555}]],
    %% the returned reports of two agents are
    ?assertNot(on(200, deliver_two({r, 1}, 777, {r, 2}, 555, 200, M1))).

%% THE RELEASE, rule 2: a brake whose server was fixed while NO agent could replay (no released agent
%% keeps a copy yet) holds nothing it can see delivered. After an hour ON, with fewer than three agents
%% having a return count, any delivery releases it; before the hour, or with a crowd of agents still
%% returned, or ... it does not.
a_quiet_brake_releases_on_any_two_deliveries_after_an_hour_test() ->
    Hour = yuzu_gw_guardian_constants:invalid_return_memory_ms(),
    {_, M0} = inval(ids(r, 1, 3), 0, new()),
    ?assert(on(0, M0)),
    %% one agent has a count (the third), and deliveries of unrelated reports a second later are
    %% NOT a release: the burst has only just begun
    ?assert(on(1000, deliver_two({g, 1}, 1, {g, 2}, 2, 1000, M0))),
    %% the counts have aged out an hour and a half later: one agent's delivery is a vote, and a
    %% second agent's releases it
    T = Hour + Hour div 2,
    ?assert(on(T, M0)),
    ?assert(on(T, deliver_report({g, 1}, 1, T, M0))),
    ?assertNot(on(T, deliver_two({g, 1}, 1, {g, 2}, 2, T, M0))).

%% The hour is counted from when the brake last turned ON, not from the first answer the brake saw.
the_hour_counts_from_when_it_turned_on_test() ->
    Hour = yuzu_gw_guardian_constants:invalid_return_memory_ms(),
    {_, M0} = inval(ids(r, 1, 3), 3 * Hour, new()),
    ?assert(on(3 * Hour, M0)),
    ?assert(on(3 * Hour + 1000, deliver_two({g, 1}, 1, {g, 2}, 2, 3 * Hour + 1000, M0))),
    %% and it is released an hour after that one
    T = 4 * Hour + 1000,
    ?assertNot(on(T, deliver_two({g, 1}, 3, {g, 2}, 4, T, M0))).

a_crowd_of_returned_agents_keeps_it_on_past_the_hour_test() ->
    Hour = yuzu_gw_guardian_constants:invalid_return_memory_ms(),
    {_, M0} = inval(ids(r, 1, 3), 0, new()),
    %% three agents are returned (each a count) every ten minutes for three hours; deliveries of
    %% unrelated reports come all along, and none of them releases it
    Final = lists:foldl(fun(T, M) ->
                            {_, Ma} = inval(ids(r, 1, 3), T, M),
                            Mb = deliver_report({g, 1}, T, T + 1, Ma),
                            ?assert(on(T + 1, Mb)),
                            Mb
                        end, M0, [600000 * I || I <- lists:seq(1, 18)]),
    ?assert(on(18 * 600000 + 2, Final)),
    ?assertEqual(3, yuzu_gw_guardian_brake:agent_returns_tracked(Final)),
    %% but once they are no longer returned, the counts age and the next delivery releases it
    T1 = 18 * 600000 + 2 * Hour,
    ?assertNot(on(T1, deliver_two({g, 1}, 9, {g, 2}, 10, T1, Final))).

%% One hostile agent that goes on being rejected, an agent a minute, cannot hold it past the hour once
%% the crowd is gone: fewer than three agents have a count.
one_hostile_agent_cannot_hold_it_past_the_hour_test() ->
    Hour = yuzu_gw_guardian_constants:invalid_return_memory_ms(),
    {_, M0} = inval(ids(r, 1, 3), 0, new()),
    Final = lists:foldl(fun(T, M) -> element(2, inval_report({lone, 1}, T, T, M)) end,
                        M0, [60000 * I || I <- lists:seq(1, 130)]),
    ?assertEqual(1, yuzu_gw_guardian_brake:agent_returns_tracked(Final)),
    T = 130 * 60000,
    ?assert(T > Hour),
    ?assert(on(T, Final)),
    %% (the lone agent's own deliveries never release it, however many)
    ?assert(on(T + 1, deliver_two({lone, 1}, 5, {lone, 1}, 6, T + 1, Final))),
    %% a second, different agent's delivery completes the vote
    ?assertNot(on(T + 1, deliver_two({g, 1}, 5, {g, 2}, 6, T + 1, Final))).

%% Quiet does not release it: nothing but a delivery does, whatever time passes.
silence_does_not_turn_it_off_test() ->
    {_, M0} = inval(ids(r, 1, 10), 0, new()),
    ?assert(on(0, M0)),
    ?assert(on(?W div 2 - 1, M0)),
    ?assert(on(?W, M0)),
    ?assert(on(10 * ?W, M0)),
    ?assert(on(100 * 3600000, M0)).

%% A server that rejects again after a release turns it back ON only by the rule: the latest answer
%% of each agent counts (a1 rejected, a1 delivered, a1 rejected again is one rejecting agent).
the_latest_answer_wins_when_it_turns_on_test() ->
    {_, M0} = inval([{a, 1}, {a, 2}], 0, new()),
    M1 = deliver([{a, 1}], 10, M0),
    {V, M2} = inval([{a, 3}], 20, M1),
    ?assertEqual([rejected], V),
    ?assertNot(on(20, M2)),
    {V2, M3} = inval([{a, 1}], 30, M2),
    ?assertEqual([server_rejecting], V2),
    ?assert(on(30, M3)).

%% Deliveries of other reports, alternating with the rejected one, cannot loop it past the agent's cap
%% and cannot reset the agent's count; they do not release the brake either (their keys were not
%% returned).
alternating_answers_cannot_loop_a_report_past_the_agent_cap_test() ->
    Cap = yuzu_gw_guardian_constants:invalid_returns_per_agent(),
    {_, M0} = inval(ids(a, 1, 3), 0, new()),
    Step = fun(I, {Acc, M}) ->
               {V, M1} = inval_report({a, 4}, 7, 100 * I, M),
               M2 = deliver_report({a, 4}, 1000000 + I, 100 * I + 1, M1),   %% another report delivered
               {[V | Acc], M2}
           end,
    {Verdicts, M3} = lists:foldl(Step, {[], M0}, lists:seq(1, Cap + 5)),
    ?assertEqual(Cap, length([x || server_rejecting <- Verdicts])),
    ?assertEqual(5, length([x || rejected <- Verdicts])),
    ?assert(on(100 * (Cap + 6), M3)).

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
%% (qe8-1: with the brake ON throughout, so the verdict observes the COUNT: at the cap the agent is
%% `rejected' while a fresh agent, compared at the same instant, is `server_rejecting'; with the brake
%% OFF both would read `rejected' whether the count was kept or cleared.)
the_per_agent_count_ages_out_test() ->
    Cap = yuzu_gw_guardian_constants:invalid_returns_per_agent(),
    Hour = yuzu_gw_guardian_constants:invalid_return_memory_ms(),
    {_, M0} = inval(ids(a, 1, 3), 0, new()),
    {_, M1} = lists:mapfoldl(fun(I, M) -> inval_report({a, 4}, I, 100 + I, M) end, M0,
                             lists:seq(1, Cap)),
    %% a minute short of half the memory: the count is kept
    T1 = Hour div 2 - 1,
    ?assert(on(T1, M1)),
    {V1, _} = inval_report({a, 4}, Cap + 1, T1, M1),
    ?assertEqual(rejected, V1),
    {F1, _} = inval_report({fresh, 1}, 1, T1, M1),
    ?assertEqual(server_rejecting, F1),
    %% past half the memory the first generation is the previous one and still counts: written at
    %% about t = 100 .. 1252, it is read at the first half step plus 2 s
    T2 = Hour div 2 + 2000,
    {V2, _} = inval_report({a, 4}, Cap + 2, T2, M1),
    ?assertEqual(rejected, V2),
    %% two hours on it is gone, and the brake is still ON by its latch
    T3 = 2 * Hour,
    ?assert(on(T3, M1)),
    {V3, _} = inval_report({a, 4}, Cap + 3, T3, M1),
    ?assertEqual(server_rejecting, V3).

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
                     [{{a, 1}, 5}, {{a, 2}, 6}, {{a, 4}, 7}]),
    ?assertEqual(1, yuzu_gw_guardian_brake:returns_tracked(M2)),
    {_, M3} = inval(ids(a, 1, 3), 30, M2),
    {V, M4} = inval_report({a, 9}, 1, 31, M3),
    ?assertEqual(rejected, V),
    ?assertEqual(4, yuzu_gw_guardian_brake:agent_returns_tracked(M4)),
    {V2, _} = inval_report({a, 1}, 3, 32, M4),
    ?assertEqual(server_rejecting, V2).

%% The delivery of a returned report clears its key, and only that report's. (The AGENT's count is
%% not touched: it is the loop bound and only time ages it.)
the_report_delivered_clears_its_key_but_not_the_agents_count_test() ->
    {_, M0} = inval(ids(a, 1, 3), 0, new()),
    {_, M1} = lists:mapfoldl(fun({F, T}, M) -> inval_report({a, 4}, F, T, M) end, M0,
                             [{7, 100}, {8, 200}]),
    ?assertEqual(3, yuzu_gw_guardian_brake:returns_tracked(M1)),
    M2 = deliver_report({a, 4}, 7, 500, M1),
    ?assertEqual(2, yuzu_gw_guardian_brake:returns_tracked(M2)),
    ?assertEqual(2, yuzu_gw_guardian_brake:agent_returns_tracked(M2)),
    %% the agent's own count survives it (two returns so far)
    Cap = yuzu_gw_guardian_constants:invalid_returns_per_agent(),
    {_, M3} = inval(ids(a, 1, 3), 600, M2),
    {Vs, _} = lists:mapfoldl(fun(F, M) -> inval_report({a, 4}, 100 + F, 700, M) end, M3,
                             lists:seq(1, Cap)),
    ?assertEqual(Cap - 2, length([x || server_rejecting <- Vs])).

%% A key is kept between half an hour and an hour after the report was last returned, and then it is
%% gone (qe8-1: the previous generation is observed through returns_tracked and through the release
%% it makes: the delivery of a key still in the previous generation releases the brake). The brake
%% stays ON the whole time, by its latch.
a_key_ages_out_test() ->
    Hour = yuzu_gw_guardian_constants:invalid_return_memory_ms(),
    {_, M0} = inval(ids(a, 1, 3), 0, new()),
    {server_rejecting, M1a} = inval_report({a, 4}, 7, 100, M0),
    {server_rejecting, M1} = inval_report({a, 5}, 8, 101, M1a),
    %% the keys at Now: an unrelated delivery ages them and removes none
    Keys = fun(Now) -> yuzu_gw_guardian_brake:returns_tracked(deliver_report({z, 0}, 1, Now, M1)) end,
    ?assertEqual(3, Keys(100)),
    %% a little over half the memory: its generation has become the previous one, and it is kept,
    %% and the deliveries of two of those reports release the brake
    T2 = Hour div 2 + 2000,
    ?assertEqual(3, Keys(T2)),
    ?assertNot(on(T2, deliver_two({a, 4}, 7, {a, 5}, 8, T2, M1))),
    %% two hours on it is gone, and the brake is still ON by its latch
    T3 = 2 * Hour,
    ?assertEqual(0, Keys(T3)),
    ?assert(on(T3, M1)).

%% A report with no fingerprint (its entry was gone) cannot be counted at all: lost.
an_unfingerprinted_report_is_lost_test() ->
    {_, M0} = inval(ids(a, 1, 3), 0, new(3)),
    {V0, _} = yuzu_gw_guardian_brake:answer_invalid({a, 1}, undefined, 10, M0),
    ?assertEqual(rejected, V0).

%% The report keys are bounded by the same Max as the agents (Max 3 holds 3 keys). When the map is FULL
%% a new report is still returned while its AGENT is below its own cap (the per-agent count bounds the
%% loop and is bounded in agents), never lost for the map's sake, and it has no key; a report that
%% already has a key keeps it. (sec3-1 / G8-5)
a_full_report_map_does_not_lose_a_report_whose_agent_is_below_its_cap_test() ->
    {[_, _, V0], M0} = lists:mapfoldl(fun({A, F}, M) -> inval_report(A, F, 0, M) end, new(3),
                                      [{{a, 1}, 101}, {{a, 2}, 102}, {{a, 3}, 303}]),
    ?assertEqual(server_rejecting, V0),
    %% the trip keyed one report; fill the map to its 3 with fresh reports of agent {a,1}
    {Vs, M1} = lists:mapfoldl(fun(F, M) -> inval_report({a, 1}, F, 10 + F, M) end, M0, lists:seq(1, 2)),
    ?assertEqual(lists:duplicate(2, server_rejecting), Vs),
    ?assertEqual(3, yuzu_gw_guardian_brake:returns_tracked(M1)),
    %% the map is full: a NEW report of the same agent, and of another, is returned, with no key
    {V1, M2} = inval_report({a, 1}, 1000, 30, M1),
    ?assertEqual(server_rejecting, V1),
    {V2, M3} = inval_report({a, 2}, 1001, 31, M2),
    ?assertEqual(server_rejecting, V2),
    ?assertEqual(3, yuzu_gw_guardian_brake:returns_tracked(M3)),
    ?assertEqual(3, yuzu_gw_guardian_brake:agent_returns_tracked(M3)),
    %% reports that ARE keyed (of two agents) stay keyed, and their delivery releases the brake;
    %% the reports that had no key do not
    {V4, M4} = inval_report({a, 1}, 1, 40, M3),
    ?assertEqual(server_rejecting, V4),
    ?assertEqual(3, yuzu_gw_guardian_brake:returns_tracked(M4)),
    ?assertNot(on(50, deliver_two({a, 1}, 1, {a, 3}, 303, 50, M4))),
    ?assert(on(50, deliver_two({a, 1}, 1000, {a, 2}, 1001, 50, M4))).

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
    ?assertEqual(3, yuzu_gw_guardian_brake:returns_tracked(M1)),
    {V, _} = inval_report({a, 1}, Cap + 1, 11, M1),
    ?assertEqual(rejected, V).

%% THE PROBE (g8sec/probe2): a real fleet-wide fault at the default size. 20000 honest agents, 14
%% reports each (280000 distinct reports, more than the brake's bound of 223,696), every one answered
%% INVALID_ARGUMENT within a half hour. Nothing is lost until an agent reaches its own cap (1152, so
%% never here) except the two answers that came before the burst was ON.
a_fleet_wide_fault_loses_no_report_until_an_agent_reaches_its_cap_test_() ->
    {timeout, 120, fun() ->
        Answers = [{A, F} || F <- lists:seq(1, 14), A <- lists:seq(1, 20000)],
        {Counts, M} = lists:foldl(
            fun({A, F}, {Cnt, Acc}) ->
                {R, Acc2} = yuzu_gw_guardian_brake:answer_invalid({a, A}, F, 1000 + (A rem 50), Acc),
                {maps:update_with(R, fun(X) -> X + 1 end, 1, Cnt), Acc2}
            end, {#{}, new(223696)}, Answers),
        ?assertEqual(#{rejected => 2, server_rejecting => 279998}, Counts),
        %% the keys stop at the bound (the map was full for the last 56,304 of them, which were
        %% returned all the same)
        ?assertEqual(223696, yuzu_gw_guardian_brake:returns_tracked(M)),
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


%% The release is not forgeable by one agent (the security review of the first latch): one agent,
%% whatever it delivers and however often, is one vote and never ends the brake; the first agent's
%% vote stands for `invalid_release_vote_ms' and then is gone.
one_agent_cannot_release_it_alone_test() ->
    {_, M0} = inval(ids(r, 1, 10), 0, new()),
    Fps = lists:seq(1, 6),
    M1 = lists:foldl(fun(F, M) -> element(2, inval_report({h, 1}, F, 100 + F, M)) end, M0, Fps),
    ?assert(on(200, M1)),
    %% the hostile agent delivers every report it had returned, at once and an hour later
    Delivered = lists:foldl(fun(F, M) -> deliver_report({h, 1}, F, 200 + F, M) end, M1, Fps),
    ?assert(on(300, Delivered)),
    Later = lists:foldl(fun(F, M) -> deliver_report({h, 1}, F + 100, 7200000 + F, M) end, Delivered, Fps),
    ?assert(on(7300000, Later)),
    %% and honest agents that are still being rejected cannot be made to look recovered by it: an
    %% honest agent's rejection afterwards leaves it ON
    {server_rejecting, M2} = inval_report({r, 11}, 9, 400, Delivered),
    ?assert(on(401, M2)).

the_first_agents_vote_expires_test() ->
    Span = yuzu_gw_guardian_constants:invalid_release_vote_ms(),
    {_, M0} = inval(ids(r, 1, 3), 0, new()),
    {server_rejecting, M1a} = inval_report({a, 1}, 1, 10, M0),
    {server_rejecting, M1b} = inval_report({a, 2}, 2, 11, M1a),
    {server_rejecting, M1} = inval_report({a, 3}, 3, 12, M1b),
    %% the second agent comes after the vote has lapsed: it is the new vote, not a release
    M2 = deliver_report({a, 1}, 1, 100, M1),
    M3 = deliver_report({a, 2}, 2, 100 + Span, M2),
    ?assert(on(100 + Span, M3)),
    %% a third agent within the second's vote completes it
    M4 = deliver_report({a, 3}, 3, 100 + Span + 1, M3),
    ?assertNot(on(100 + Span + 1, M4)),
    %% and the second inside the first's span does
    ?assertNot(on(100 + Span - 1, deliver_report({a, 2}, 2, 100 + Span - 1, M2))).

%% A report's identity is a 128 bit hash of the frame: stable for the same frame (whatever order its
%% map was built in), different for any other, and not a 32 bit hash an agent can make collide.
a_report_is_identified_by_a_cryptographic_hash_test() ->
    F = fun(L) -> yuzu_gw_guardian_brake:report_fingerprint(maps:from_list(L)) end,
    A = F([{plugin, <<"__guard__">>}, {action, <<"event">>}, {payload, <<1, 2, 3>>}]),
    B = F([{payload, <<1, 2, 3>>}, {action, <<"event">>}, {plugin, <<"__guard__">>}]),
    C = F([{plugin, <<"__guard__">>}, {action, <<"event">>}, {payload, <<1, 2, 4>>}]),
    ?assertEqual(16, byte_size(A)),
    ?assertEqual(A, B),
    ?assertNotEqual(A, C),
    ?assertEqual(A, F([{plugin, <<"__guard__">>}, {action, <<"event">>}, {payload, <<1, 2, 3>>}])).
