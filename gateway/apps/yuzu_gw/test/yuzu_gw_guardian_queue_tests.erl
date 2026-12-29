%%%-------------------------------------------------------------------
%%% @doc Unit tests for yuzu_gw_guardian_queue, the pure per-agent retry index
%%% for held Guardian forwards (see its module doc for the contract).
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_guardian_queue_tests).
-include_lib("eunit/include/eunit.hrl").

%% R = 1.0 makes the jitter factor exactly 1.0, so delays are the nominal ones.
q() -> yuzu_gw_guardian_queue:new(#{rand => fun() -> 1.0 end}).

put_all(AgentId, Ids, Q) ->
    lists:foldl(fun(Id, Acc) ->
                    {queued, Acc1} = yuzu_gw_guardian_queue:put(AgentId, Id, 0, 0, Acc),
                    Acc1
                end, Q, Ids).

%% Take the next ready entry at Now, expecting one.
take(Now, Q) ->
    {ok, Agent, Id, Attempts, Q1} = yuzu_gw_guardian_queue:next(Now, Q),
    {Agent, Id, Attempts, Q1}.

deliver(Agent, Q) ->
    {ok, Q1} = yuzu_gw_guardian_queue:done(Agent, delivered, Q),
    Q1.

%%--------------------------------------------------------------------
%% Order, exclusion, fairness
%%--------------------------------------------------------------------

empty_index_test() ->
    Q = q(),
    ?assertEqual(empty, yuzu_gw_guardian_queue:next(0, Q)),
    ?assertEqual(0, yuzu_gw_guardian_queue:size(Q)),
    ?assertEqual(none, yuzu_gw_guardian_queue:next_due(Q)).

per_agent_order_is_put_order_test() ->
    Q0 = put_all(a, [1, 2, 3, 4], q()),
    {a, 1, 0, Q1} = take(0, Q0),
    {a, 2, 0, Q3} = take(0, deliver(a, Q1)),
    {a, 3, 0, Q5} = take(0, deliver(a, Q3)),
    {a, 4, 0, Q7} = take(0, deliver(a, Q5)),
    Q8 = deliver(a, Q7),
    ?assertEqual(empty, yuzu_gw_guardian_queue:next(0, Q8)),
    ?assertEqual(0, yuzu_gw_guardian_queue:size(Q8)).

an_agent_with_a_send_in_flight_is_not_offered_again_test() ->
    Q0 = put_all(a, [1, 2], q()),
    {a, 1, 0, Q1} = take(0, Q0),
    ?assertEqual(empty, yuzu_gw_guardian_queue:next(0, Q1)),
    ?assertEqual(1, yuzu_gw_guardian_queue:in_flight(Q1)),
    ?assertEqual({1, 0}, yuzu_gw_guardian_queue:agent_in_flight(a, Q1)),
    %% a put while a send is in flight only appends
    {queued, Q2} = yuzu_gw_guardian_queue:put(a, 3, 0, 0, Q1),
    ?assertEqual(empty, yuzu_gw_guardian_queue:next(0, Q2)),
    ?assertEqual([{2, 0}, {3, 0}], yuzu_gw_guardian_queue:agent_entries(a, Q2)),
    %% the result releases the agent
    {a, 2, 0, _} = take(0, deliver(a, Q2)).

other_agents_are_offered_while_one_is_in_flight_test() ->
    Q0 = put_all(b, [10], put_all(a, [1, 2], q())),
    {a, 1, 0, Q1} = take(0, Q0),
    {b, 10, 0, Q2} = take(0, Q1),
    ?assertEqual(empty, yuzu_gw_guardian_queue:next(0, Q2)),
    ?assertEqual(2, yuzu_gw_guardian_queue:in_flight(Q2)),
    ?assertEqual(1, yuzu_gw_guardian_queue:queued(Q2)),
    ?assertEqual(3, yuzu_gw_guardian_queue:size(Q2)).

ring_is_round_robin_test() ->
    Q0 = put_all(c, [30, 31], put_all(b, [20], put_all(a, [10, 11, 12], q()))),
    {a, 10, _, Q1} = take(0, Q0),
    {b, 20, _, Q2} = take(0, Q1),
    {c, 30, _, Q3} = take(0, Q2),
    %% results arrive in a different order than they were taken; the ring order
    %% is the order agents became ready again
    Q4 = deliver(c, Q3),
    Q5 = deliver(a, Q4),
    Q6 = deliver(b, Q5),
    {c, 31, _, Q7} = take(0, Q6),
    {a, 11, _, Q8} = take(0, Q7),
    ?assertEqual(empty, yuzu_gw_guardian_queue:next(0, Q8)),
    ?assertEqual(0, length(yuzu_gw_guardian_queue:agent_entries(b, Q8))).

a_deep_backlog_does_not_starve_a_shallow_agent_test() ->
    Q0 = put_all(b, [900], put_all(a, lists:seq(1, 100), q())),
    {a, 1, _, Q1} = take(0, Q0),
    Q2 = deliver(a, Q1),
    %% a is back, but b was ready first and goes first
    {b, 900, _, Q3} = take(0, Q2),
    {a, 2, _, _} = take(0, deliver(b, Q3)).

%%--------------------------------------------------------------------
%% No coalescing
%%--------------------------------------------------------------------

there_is_no_coalescing_test() ->
    %% the same event content under distinct ids is distinct entries; nothing is
    %% replaced and every one is returned
    Q0 = put_all(a, lists:seq(1, 50), q()),
    ?assertEqual(50, yuzu_gw_guardian_queue:size(Q0)),
    Ids = drain(Q0, 0, []),
    ?assertEqual(lists:seq(1, 50), Ids).

drain(Q, Now, Acc) ->
    case yuzu_gw_guardian_queue:next(Now, Q) of
        {ok, Agent, Id, _, Q1} -> drain(deliver(Agent, Q1), Now, [Id | Acc]);
        empty -> lists:reverse(Acc)
    end.

a_second_put_of_a_held_id_is_a_duplicate_test() ->
    Q0 = put_all(a, [1, 2], q()),
    {duplicate, Q1} = yuzu_gw_guardian_queue:put(a, 1, 0, 0, Q0),
    ?assertEqual(2, yuzu_gw_guardian_queue:size(Q1)),
    {a, 1, 0, Q2} = take(0, Q1),
    %% still a duplicate while in flight, and under another agent
    {duplicate, Q3} = yuzu_gw_guardian_queue:put(b, 1, 0, 0, Q2),
    ?assertEqual(2, yuzu_gw_guardian_queue:size(Q3)),
    ?assert(yuzu_gw_guardian_queue:contains(1, Q3)),
    %% once done, the id is free again
    Q4 = deliver(a, Q3),
    ?assertNot(yuzu_gw_guardian_queue:contains(1, Q4)),
    ?assertMatch({queued, _}, yuzu_gw_guardian_queue:put(a, 1, 0, 0, Q4)).

%%--------------------------------------------------------------------
%% Retry, attempts, backoff
%%--------------------------------------------------------------------

retry_returns_the_entry_to_the_head_test() ->
    Q0 = put_all(a, [1, 2, 3], q()),
    {a, 1, 0, Q1} = take(1000, Q0),
    {ok, 1, Due, Q2} = yuzu_gw_guardian_queue:retry(a, 1000, Q1),
    ?assertEqual(1500, Due),
    ?assertEqual([{1, 1}, {2, 0}, {3, 0}], yuzu_gw_guardian_queue:agent_entries(a, Q2)),
    ?assertEqual(none, yuzu_gw_guardian_queue:agent_in_flight(a, Q2)),
    %% it is the head, not behind 2 and 3, once the backoff has elapsed
    ?assertEqual({wait, 1500}, yuzu_gw_guardian_queue:next(1499, Q2)),
    {a, 1, 1, _} = take(1500, Q2).

attempts_count_every_retry_test() ->
    Q0 = put_all(a, [1], q()),
    {a, 1, 0, Q1} = take(0, Q0),
    {ok, 1, D1, Q2} = yuzu_gw_guardian_queue:retry(a, 0, Q1),
    {a, 1, 1, Q3} = take(D1, Q2),
    {ok, 2, D2, Q4} = yuzu_gw_guardian_queue:retry(a, D1, Q3),
    {a, 1, 2, _} = take(D2, Q4).

a_recovered_entry_keeps_its_stored_attempts_test() ->
    {queued, Q0} = yuzu_gw_guardian_queue:put(a, 1, 7, 0, q()),
    {a, 1, 7, Q1} = take(0, Q0),
    {ok, 8, _, _} = yuzu_gw_guardian_queue:retry(a, 0, Q1).

backoff_doubles_to_the_cap_test() ->
    Delays = [yuzu_gw_guardian_queue:backoff_ms(F, 1.0) || F <- lists:seq(1, 9)],
    ?assertEqual([500, 1000, 2000, 4000, 8000, 15000, 15000, 15000, 15000], Delays),
    %% far past any plausible count: still the cap, no overflow
    ?assertEqual(15000, yuzu_gw_guardian_queue:backoff_ms(100000, 1.0)).

backoff_jitter_is_half_to_full_test() ->
    ?assertEqual(250, yuzu_gw_guardian_queue:backoff_ms(1, 0.0)),
    ?assertEqual(375, yuzu_gw_guardian_queue:backoff_ms(1, 0.5)),
    ?assertEqual(7500, yuzu_gw_guardian_queue:backoff_ms(6, 0.0)),
    %% out-of-range draws are clamped
    ?assertEqual(250, yuzu_gw_guardian_queue:backoff_ms(1, -3.0)),
    ?assertEqual(500, yuzu_gw_guardian_queue:backoff_ms(1, 9.0)).

the_random_source_is_the_injected_one_test() ->
    Q0 = yuzu_gw_guardian_queue:new(#{rand => fun() -> 0.0 end}),
    {queued, Q1} = yuzu_gw_guardian_queue:put(a, 1, 0, 0, Q0),
    {a, 1, 0, Q2} = take(0, Q1),
    {ok, 1, Due, _} = yuzu_gw_guardian_queue:retry(a, 100, Q2),
    ?assertEqual(100 + 250, Due).

the_default_random_source_stays_in_range_test() ->
    Q0 = yuzu_gw_guardian_queue:new(),
    {queued, Q1} = yuzu_gw_guardian_queue:put(a, 1, 0, 0, Q0),
    {a, 1, 0, Q2} = take(0, Q1),
    {ok, 1, Due, _} = yuzu_gw_guardian_queue:retry(a, 0, Q2),
    ?assert(Due >= 250 andalso Due =< 500).

consecutive_failures_lengthen_the_delay_test() ->
    Q0 = put_all(a, [1], q()),
    {a, 1, 0, Q1} = take(0, Q0),
    {ok, 1, 500, Q2} = yuzu_gw_guardian_queue:retry(a, 0, Q1),
    {a, 1, 1, Q3} = take(500, Q2),
    {ok, 2, 1500, Q4} = yuzu_gw_guardian_queue:retry(a, 500, Q3),
    ?assertEqual(2, yuzu_gw_guardian_queue:fails(a, Q4)),
    {a, 1, 2, Q5} = take(1500, Q4),
    {ok, 3, 3500, _} = yuzu_gw_guardian_queue:retry(a, 1500, Q5).

a_delivered_result_resets_the_backoff_test() ->
    Q0 = put_all(a, [1, 2], q()),
    {a, 1, 0, Q1} = take(0, Q0),
    {ok, 1, 500, Q2} = yuzu_gw_guardian_queue:retry(a, 0, Q1),
    {a, 1, 1, Q3} = take(500, Q2),
    Q4 = deliver(a, Q3),
    ?assertEqual(0, yuzu_gw_guardian_queue:fails(a, Q4)),
    %% entry 2 is ready at once, not after the old due time
    {a, 2, 0, Q5} = take(500, Q4),
    {ok, 1, 1000, _} = yuzu_gw_guardian_queue:retry(a, 500, Q5).

a_retired_result_keeps_the_failure_count_test() ->
    Q0 = put_all(a, [1, 2], q()),
    {a, 1, 0, Q1} = take(0, Q0),
    {ok, 1, 500, Q2} = yuzu_gw_guardian_queue:retry(a, 0, Q1),
    {a, 1, 1, Q3} = take(500, Q2),
    {ok, Q4} = yuzu_gw_guardian_queue:done(a, retired, Q3),
    ?assertEqual(1, yuzu_gw_guardian_queue:fails(a, Q4)),
    ?assertEqual(1, yuzu_gw_guardian_queue:size(Q4)),
    %% the agent's next entry is offered without a further wait, and its next
    %% failure continues the count
    {a, 2, 0, Q5} = take(500, Q4),
    {ok, 1, Due, _} = yuzu_gw_guardian_queue:retry(a, 500, Q5),
    ?assertEqual(500 + 1000, Due).

an_agent_in_backoff_does_not_block_the_others_test() ->
    Q0 = put_all(b, [20], put_all(a, [1], q())),
    {a, 1, 0, Q1} = take(0, Q0),
    {ok, 1, 500, Q2} = yuzu_gw_guardian_queue:retry(a, 0, Q1),
    {b, 20, 0, Q3} = take(0, Q2),
    ?assertEqual({wait, 500}, yuzu_gw_guardian_queue:next(0, Q3)),
    ?assertEqual(500, yuzu_gw_guardian_queue:next_due(Q3)),
    {a, 1, 1, _} = take(500, Q3).

agents_leave_backoff_in_due_order_test() ->
    Q0 = put_all(c, [3], put_all(b, [2], put_all(a, [1], q()))),
    {a, 1, 0, Q1} = take(0, Q0),
    {b, 2, 0, Q2} = take(0, Q1),
    {c, 3, 0, Q3} = take(0, Q2),
    %% c fails first, so it is due first; a is due before b
    {ok, _, 500, Q4} = yuzu_gw_guardian_queue:retry(c, 0, Q3),
    {ok, _, 600, Q5} = yuzu_gw_guardian_queue:retry(a, 100, Q4),
    {ok, _, 800, Q6} = yuzu_gw_guardian_queue:retry(b, 300, Q5),
    ?assertEqual({wait, 500}, yuzu_gw_guardian_queue:next(0, Q6)),
    {c, 3, _, Q7} = take(500, Q6),
    ?assertEqual({wait, 600}, yuzu_gw_guardian_queue:next(500, Q7)),
    %% at 900 both a and b are due; a became due first, so a is first
    {a, 1, _, Q8} = take(900, Q7),
    {b, 2, _, _} = take(900, Q8).

retry_and_done_without_a_send_in_flight_are_errors_test() ->
    Q0 = put_all(a, [1], q()),
    ?assertEqual({error, not_in_flight}, yuzu_gw_guardian_queue:retry(a, 0, Q0)),
    ?assertEqual({error, not_in_flight}, yuzu_gw_guardian_queue:done(a, delivered, Q0)),
    ?assertEqual({error, not_in_flight}, yuzu_gw_guardian_queue:retry(nobody, 0, Q0)),
    ?assertEqual({error, not_in_flight}, yuzu_gw_guardian_queue:done(nobody, retired, Q0)).

a_put_to_an_idle_agent_in_backoff_waits_test() ->
    Q0 = put_all(a, [1], q()),
    {a, 1, 0, Q1} = take(0, Q0),
    {ok, 1, 500, Q2} = yuzu_gw_guardian_queue:retry(a, 0, Q1),
    {queued, Q3} = yuzu_gw_guardian_queue:put(a, 2, 0, 10, Q2),
    ?assertEqual({wait, 500}, yuzu_gw_guardian_queue:next(10, Q3)),
    ?assertEqual([{1, 1}, {2, 0}], yuzu_gw_guardian_queue:agent_entries(a, Q3)).

an_idle_agent_is_forgotten_test() ->
    Q0 = put_all(a, [1], q()),
    {a, 1, 0, Q1} = take(0, Q0),
    Q2 = deliver(a, Q1),
    ?assertEqual([], yuzu_gw_guardian_queue:agent_entries(a, Q2)),
    ?assertEqual(none, yuzu_gw_guardian_queue:agent_in_flight(a, Q2)),
    ?assertEqual(0, yuzu_gw_guardian_queue:fails(a, Q2)),
    ?assertEqual(0, yuzu_gw_guardian_queue:size(Q2)).

%%--------------------------------------------------------------------
%% A random run: per-agent order survives retries, nothing is lost
%%--------------------------------------------------------------------

random_run_keeps_per_agent_order_and_loses_nothing_test() ->
    _ = rand:seed(exsss, {1, 2, 3}),
    Agents = lists:seq(1, 12),
    Puts = [{lists:nth(rand:uniform(12), Agents), N} || N <- lists:seq(1, 400)],
    Q0 = lists:foldl(fun({A, N}, Acc) ->
                         {queued, Acc1} = yuzu_gw_guardian_queue:put(A, N, 0, 0, Acc),
                         Acc1
                     end, q(), Puts),
    Delivered = run(Q0, 0, []),
    ?assertEqual(400, length(Delivered)),
    [?assertEqual([N || {A, N} <- Puts, A =:= Ag],
                  [N || {A, N} <- Delivered, A =:= Ag]) || Ag <- Agents].

%% Fail about a third of the sends; every entry is eventually delivered.
run(Q, Now, Acc) ->
    case yuzu_gw_guardian_queue:next(Now, Q) of
        {ok, Agent, Id, _Att, Q1} ->
            case rand:uniform(3) of
                1 ->
                    {ok, _, _, Q2} = yuzu_gw_guardian_queue:retry(Agent, Now, Q1),
                    run(Q2, Now, Acc);
                _ ->
                    run(deliver(Agent, Q1), Now, [{Agent, Id} | Acc])
            end;
        {wait, Due} ->
            run(Q, Due, Acc);
        empty ->
            0 = yuzu_gw_guardian_queue:size(Q),
            lists:reverse(Acc)
    end.

%%--------------------------------------------------------------------
%% remove/2
%%--------------------------------------------------------------------

remove_takes_a_queued_entry_out_and_keeps_the_order_of_the_rest_test() ->
    Q0 = lists:foldl(fun(N, Acc) -> {queued, A} = yuzu_gw_guardian_queue:put(a, N, 0, 0, Acc), A end,
                     q(), [1, 2, 3]),
    {ok, a, Q1} = yuzu_gw_guardian_queue:remove(2, Q0),
    ?assertEqual(2, yuzu_gw_guardian_queue:size(Q1)),
    ?assertNot(yuzu_gw_guardian_queue:contains(2, Q1)),
    ?assertEqual([{1, 0}, {3, 0}], yuzu_gw_guardian_queue:agent_entries(a, Q1)),
    %% a removed id can be put again
    ?assertMatch({queued, _}, yuzu_gw_guardian_queue:put(a, 2, 0, 0, Q1)).

remove_refuses_an_entry_in_flight_and_an_unknown_one_test() ->
    {queued, Q0} = yuzu_gw_guardian_queue:put(a, 1, 0, 0, q()),
    {ok, a, 1, 0, Q1} = yuzu_gw_guardian_queue:next(0, Q0),
    ?assertEqual({error, in_flight}, yuzu_gw_guardian_queue:remove(1, Q1)),
    ?assertEqual(1, yuzu_gw_guardian_queue:size(Q1)),
    ?assertEqual({error, unknown}, yuzu_gw_guardian_queue:remove(99, Q1)).

an_agent_emptied_by_remove_is_forgotten_by_next_test() ->
    {queued, Q0} = yuzu_gw_guardian_queue:put(a, 1, 0, 0, q()),
    {queued, Q1} = yuzu_gw_guardian_queue:put(b, 2, 0, 0, Q0),
    {ok, a, Q2} = yuzu_gw_guardian_queue:remove(1, Q1),
    %% a is still in the ring but has nothing: next/2 skips it and serves b
    ?assertMatch({ok, b, 2, 0, _}, yuzu_gw_guardian_queue:next(0, Q2)),
    {ok, b, Q3} = yuzu_gw_guardian_queue:remove(2, Q2),
    ?assertEqual(empty, yuzu_gw_guardian_queue:next(0, Q3)),
    ?assertEqual(0, yuzu_gw_guardian_queue:size(Q3)).

an_agent_in_backoff_emptied_by_remove_is_forgotten_when_due_test() ->
    {queued, Q0} = yuzu_gw_guardian_queue:put(a, 1, 0, 0, q()),
    {ok, a, 1, 0, Q1} = yuzu_gw_guardian_queue:next(0, Q0),
    {ok, _, Due, Q2} = yuzu_gw_guardian_queue:retry(a, 0, Q1),
    {ok, a, Q3} = yuzu_gw_guardian_queue:remove(1, Q2),
    ?assertEqual(empty, yuzu_gw_guardian_queue:next(Due, Q3)).

a_negative_monotonic_clock_offers_a_new_agent_at_once_test() ->
    %% erlang:monotonic_time/1 may be negative; a fresh agent is ready at any reading
    Now = -123456789,
    {queued, Q0} = yuzu_gw_guardian_queue:put(a, 1, 0, Now, q()),
    {ok, a, 1, 0, Q1} = yuzu_gw_guardian_queue:next(Now, Q0),
    {ok, Q2} = yuzu_gw_guardian_queue:done(a, delivered, Q1),
    {queued, Q3} = yuzu_gw_guardian_queue:put(a, 2, 0, Now, Q2),
    ?assertMatch({ok, a, 2, 0, _}, yuzu_gw_guardian_queue:next(Now, Q3)).

%%--------------------------------------------------------------------
%% remove/2 is lazy (perf-2): counts are right at once, next/2 skips the removed
%%--------------------------------------------------------------------

lazy_remove_keeps_the_counts_and_the_order_test() ->
    Q0 = put_all(a, [1, 2, 3, 4, 5], q()),
    {ok, a, Q1} = yuzu_gw_guardian_queue:remove(1, Q0),   %% the head
    {ok, a, Q2} = yuzu_gw_guardian_queue:remove(3, Q1),   %% the middle
    {ok, a, Q3} = yuzu_gw_guardian_queue:remove(5, Q2),   %% the tail
    ?assertEqual(2, yuzu_gw_guardian_queue:size(Q3)),
    ?assertEqual(2, yuzu_gw_guardian_queue:queued(Q3)),
    ?assertEqual(0, yuzu_gw_guardian_queue:in_flight(Q3)),
    ?assertEqual([{2, 0}, {4, 0}], yuzu_gw_guardian_queue:agent_entries(a, Q3)),
    {a, 2, 0, Q4} = take(0, Q3),
    ?assertEqual(2, yuzu_gw_guardian_queue:size(Q4)),
    ?assertEqual(1, yuzu_gw_guardian_queue:queued(Q4)),
    {a, 4, 0, Q6} = take(0, deliver(a, Q4)),
    ?assertEqual({error, in_flight}, yuzu_gw_guardian_queue:remove(4, Q6)),
    Q7 = deliver(a, Q6),
    ?assertEqual(0, yuzu_gw_guardian_queue:size(Q7)),
    ?assertEqual(empty, yuzu_gw_guardian_queue:next(0, Q7)).

a_removed_id_put_again_is_sent_once_in_its_new_place_test() ->
    Q0 = put_all(a, [1, 2, 3], q()),
    {ok, a, Q1} = yuzu_gw_guardian_queue:remove(2, Q0),
    {queued, Q2} = yuzu_gw_guardian_queue:put(a, 2, 0, 0, Q1),
    ?assertEqual([{1, 0}, {3, 0}, {2, 0}], yuzu_gw_guardian_queue:agent_entries(a, Q2)),
    {a, 1, 0, Q3} = take(0, Q2),
    {a, 3, 0, Q4} = take(0, deliver(a, Q3)),
    {a, 2, 0, Q5} = take(0, deliver(a, Q4)),
    ?assertEqual(empty, yuzu_gw_guardian_queue:next(0, deliver(a, Q5))).

a_removed_head_is_skipped_after_a_retry_test() ->
    %% 1 is in flight and fails; 2 (behind it) is removed; the retried 1 stays first
    Q0 = put_all(a, [1, 2, 3], q()),
    {a, 1, 0, Q1} = take(0, Q0),
    {ok, a, Q2} = yuzu_gw_guardian_queue:remove(2, Q1),
    {ok, 1, Due, Q3} = yuzu_gw_guardian_queue:retry(a, 0, Q2),
    {a, 1, 1, Q4} = take(Due, Q3),
    {a, 3, 0, _} = take(Due, deliver(a, Q4)).

lazy_remove_agrees_with_a_list_model_under_a_random_run_test() ->
    _ = rand:seed(exsss, {7, 11, 13}),
    Agents = [a, b, c],
    Pick = fun() -> lists:nth(rand:uniform(3), Agents) end,
    Step = fun(_, {Q, Model, Next}) ->
               case rand:uniform(4) of
                   1 ->
                       Ag = Pick(),
                       {queued, Q1} = yuzu_gw_guardian_queue:put(Ag, Next, 0, 0, Q),
                       {Q1, Model#{Ag := maps:get(Ag, Model) ++ [Next]}, Next + 1};
                   2 ->
                       Ag = Pick(),
                       case maps:get(Ag, Model) of
                           [] ->
                               {Q, Model, Next};
                           L ->
                               Id = lists:nth(rand:uniform(length(L)), L),
                               {ok, Ag, Q1} = yuzu_gw_guardian_queue:remove(Id, Q),
                               {Q1, Model#{Ag := L -- [Id]}, Next}
                       end;
                   _ ->
                       %% send the front agent's head and deliver it at once
                       case yuzu_gw_guardian_queue:next(0, Q) of
                           empty ->
                               ?assertEqual([], lists:append(maps:values(Model))),
                               {Q, Model, Next};
                           {ok, Ag, Id, 0, Q1} ->
                               [Id | Rest] = maps:get(Ag, Model),
                               {ok, Q2} = yuzu_gw_guardian_queue:done(Ag, delivered, Q1),
                               {Q2, Model#{Ag := Rest}, Next}
                       end
               end
           end,
    {Q, Model, _} = lists:foldl(Step, {q(), #{a => [], b => [], c => []}, 1}, lists:seq(1, 3000)),
    ?assertEqual(lists:sum([length(L) || L <- maps:values(Model)]), yuzu_gw_guardian_queue:size(Q)),
    [?assertEqual([{I, 0} || I <- maps:get(Ag, Model)], yuzu_gw_guardian_queue:agent_entries(Ag, Q))
     || Ag <- Agents].

%% The sweep removes entries while nothing is sent (the breaker is open): the index
%% must not keep what it removed. Many admit-then-expire cycles for the same agents,
%% no next/2: the cells it keeps stay within a small constant of the live entries.
removals_without_next_do_not_grow_the_index_test() ->
    Agents = [a, b, c],
    Cycle = fun(Round, Q0) ->
                Ids = [{Round, I} || I <- lists:seq(1, 40)],
                Q1 = lists:foldl(
                       fun({R, I} = Id, Acc) ->
                           Ag = lists:nth((I rem 3) + 1, Agents),
                           {queued, A} = yuzu_gw_guardian_queue:put(Ag, Id, 0, 0, Acc),
                           _ = R,
                           A
                       end, Q0, Ids),
                %% keep two live entries per round, remove the rest
                lists:foldl(fun({_, I} = Id, Acc) when I > 2 ->
                                {ok, _, A} = yuzu_gw_guardian_queue:remove(Id, Acc), A;
                               (_, Acc) -> Acc
                            end, Q1, Ids)
            end,
    Rounds = 500,
    Q = lists:foldl(Cycle, q(), lists:seq(1, Rounds)),
    Live = yuzu_gw_guardian_queue:size(Q),
    ?assertEqual(Rounds * 2, Live),
    %% the cells it keeps are bounded by a small constant of the live entries
    %% (a live cell, plus a cell and a tombstone per dead entry, dead <= live or < 8 per agent)
    ?assert(yuzu_gw_guardian_queue:internal_size(Q) =< 3 * Live + 3 * 14).

removing_every_entry_of_an_agent_empties_it_at_once_test() ->
    Ids = lists:seq(1, 5),
    Q0 = put_all(a, Ids, q()),
    Q1 = lists:foldl(fun(Id, Acc) -> {ok, a, A} = yuzu_gw_guardian_queue:remove(Id, Acc), A end,
                     Q0, Ids),
    ?assertEqual(0, yuzu_gw_guardian_queue:size(Q1)),
    ?assertEqual(0, yuzu_gw_guardian_queue:internal_size(Q1)),
    ?assertEqual(empty, yuzu_gw_guardian_queue:next(0, Q1)).

compaction_keeps_order_and_a_retried_head_test() ->
    Ids = lists:seq(1, 40),
    Q0 = put_all(a, Ids, q()),
    {a, 1, 0, Q1} = take(0, Q0),
    %% remove 2..30 (more than half of the FIFO is dead: it is compacted on the way)
    Q2 = lists:foldl(fun(Id, Acc) -> {ok, a, A} = yuzu_gw_guardian_queue:remove(Id, Acc), A end,
                     Q1, lists:seq(2, 30)),
    ?assertEqual([{I, 0} || I <- lists:seq(31, 40)], yuzu_gw_guardian_queue:agent_entries(a, Q2)),
    %% dead entries (a cell and a tombstone each) are at most as many as the live ones
    ?assert(yuzu_gw_guardian_queue:internal_size(Q2) =< 3 * 10),
    {ok, 1, Due, Q3} = yuzu_gw_guardian_queue:retry(a, 0, Q2),
    {a, 1, 1, Q4} = take(Due, Q3),
    {a, 31, 0, _} = take(Due, deliver(a, Q4)).

%%--------------------------------------------------------------------
%% K5 (COD-03): an agent whose entries are all removed is forgotten at once
%%--------------------------------------------------------------------

%% remove/2 used to leave an agent whose last entry it took out in the map and in the ring (or
%% the waiting set) until next/2 reached it, and next/2 dropped the cleaned index again when it
%% answered `empty' or `wait', so the upstream process kept the old one: after an outage in which
%% every held entry of N departed agents expired, the index held N agents and every quiet drain
%% walked them (about 4 ms and 4 MB per 20,000 agents). remove/2 now forgets the agent when its
%% last live entry goes, from the ring or the waiting set too.

removing_every_entry_of_n_agents_leaves_no_trace_test() ->
    Q0 = q(),
    Q1 = lists:foldl(fun(I, Acc) ->
                         {queued, A1} = yuzu_gw_guardian_queue:put({agent, I}, {id, I}, 0, 0, Acc),
                         {ok, {agent, I}, A2} = yuzu_gw_guardian_queue:remove({id, I}, A1),
                         A2
                     end, Q0, lists:seq(1, 5000)),
    ?assertEqual(0, yuzu_gw_guardian_queue:agent_count(Q1)),
    ?assertEqual(0, yuzu_gw_guardian_queue:placed_count(Q1)),
    ?assertEqual(0, yuzu_gw_guardian_queue:internal_size(Q1)),
    ?assertEqual(erts_debug:flat_size(Q0), erts_debug:flat_size(Q1)),
    ?assertEqual(empty, yuzu_gw_guardian_queue:next(0, Q1)),
    ?assertEqual(none, yuzu_gw_guardian_queue:next_due(Q1)),
    %% what a quiet drain costs does not depend on the agents that came and went
    ?assert(reductions(fun() -> yuzu_gw_guardian_queue:next(0, Q1) end)
                =< 2 * reductions(fun() -> yuzu_gw_guardian_queue:next(0, Q0) end) + 50).

reductions(Fun) ->
    {reductions, R0} = process_info(self(), reductions),
    _ = [Fun() || _ <- lists:seq(1, 20)],
    {reductions, R1} = process_info(self(), reductions),
    R1 - R0.

an_agent_in_the_ring_waiting_or_in_flight_is_handled_by_where_it_is_test() ->
    %% in the ring: gone from it
    {queued, Q1} = yuzu_gw_guardian_queue:put(ring, 1, 0, 0, q()),
    {ok, ring, Q2} = yuzu_gw_guardian_queue:remove(1, Q1),
    ?assertEqual({0, 0}, {yuzu_gw_guardian_queue:agent_count(Q2), yuzu_gw_guardian_queue:placed_count(Q2)}),
    %% in the waiting set (a retry put it there): gone from it, no timer to arm
    {queued, W1} = yuzu_gw_guardian_queue:put(wait, 2, 0, 0, q()),
    {ok, wait, 2, 0, W2} = yuzu_gw_guardian_queue:next(0, W1),
    {ok, _, _Due, W3} = yuzu_gw_guardian_queue:retry(wait, 0, W2),
    ?assertEqual(1, yuzu_gw_guardian_queue:placed_count(W3)),
    {ok, wait, W4} = yuzu_gw_guardian_queue:remove(2, W3),
    ?assertEqual({0, 0}, {yuzu_gw_guardian_queue:agent_count(W4), yuzu_gw_guardian_queue:placed_count(W4)}),
    ?assertEqual(none, yuzu_gw_guardian_queue:next_due(W4)),
    %% with a send in flight and its other entry removed: the agent stays (the result is still
    %% to come) and goes when the result arrives
    F0 = put_all(fl, [3, 4], q()),
    {fl, 3, 0, F1} = take(0, F0),
    {ok, fl, F2} = yuzu_gw_guardian_queue:remove(4, F1),
    ?assertEqual({1, 0}, {yuzu_gw_guardian_queue:agent_count(F2), yuzu_gw_guardian_queue:placed_count(F2)}),
    ?assertEqual({3, 0}, yuzu_gw_guardian_queue:agent_in_flight(fl, F2)),
    F3 = deliver(fl, F2),
    ?assertEqual({0, 0}, {yuzu_gw_guardian_queue:agent_count(F3), yuzu_gw_guardian_queue:placed_count(F3)}),
    ?assertEqual(0, yuzu_gw_guardian_queue:internal_size(F3)).

an_agent_put_again_after_it_was_forgotten_is_offered_once_test() ->
    {queued, Q1} = yuzu_gw_guardian_queue:put(a, 1, 0, 0, q()),
    {ok, a, Q2} = yuzu_gw_guardian_queue:remove(1, Q1),
    {queued, Q3} = yuzu_gw_guardian_queue:put(a, 2, 0, 0, Q2),
    ?assertEqual(1, yuzu_gw_guardian_queue:placed_count(Q3)),
    {a, 2, 0, Q4} = take(0, Q3),
    %% one send in flight, nothing else to offer: the old placement left nothing behind
    ?assertEqual(1, yuzu_gw_guardian_queue:in_flight(Q4)),
    ?assertEqual(empty, yuzu_gw_guardian_queue:next(0, Q4)),
    ?assertEqual({2, 0}, yuzu_gw_guardian_queue:agent_in_flight(a, Q4)),
    %% and the same through a backoff: removed while waiting, put again, due again
    {ok, _, Due, Q5} = yuzu_gw_guardian_queue:retry(a, 0, Q4),
    {ok, a, Q6} = yuzu_gw_guardian_queue:remove(2, Q5),
    {queued, Q7} = yuzu_gw_guardian_queue:put(a, 3, 0, 0, Q6),
    {a, 3, 0, Q8} = take(Due, Q7),
    ?assertEqual(empty, yuzu_gw_guardian_queue:next(Due, Q8)),
    ?assertEqual(1, yuzu_gw_guardian_queue:in_flight(Q8)).

%% A random run of put, next, retry, done and remove against the number of agents with
%% something held: the index never keeps an agent that has nothing queued, in flight or in backoff.
the_index_keeps_only_agents_with_something_to_offer_under_a_random_run_test() ->
    rand:seed(exsss, {5, 11, 29}),
    Q = lists:foldl(fun(I, Acc) -> random_step(I, Acc) end, q(), lists:seq(1, 3000)),
    Held = held_by_agent(Q),
    ?assertEqual(maps:size(Held), yuzu_gw_guardian_queue:agent_count(Q)),
    ?assert(yuzu_gw_guardian_queue:placed_count(Q) =< yuzu_gw_guardian_queue:agent_count(Q)).

held_by_agent(Q) ->
    %% the agents a drain could still touch: queued entries or a send in flight
    Agents = [A || A <- lists:seq(1, 12),
                   yuzu_gw_guardian_queue:agent_entries(A, Q) =/= []
                       orelse yuzu_gw_guardian_queue:agent_in_flight(A, Q) =/= none],
    maps:from_list([{A, true} || A <- Agents]).

random_step(I, Q) ->
    A = rand:uniform(12),
    case rand:uniform(5) of
        1 -> {_, Q1} = yuzu_gw_guardian_queue:put(A, {I, A}, 0, I, Q), Q1;
        2 -> case yuzu_gw_guardian_queue:next(I, Q) of
                 {ok, _, _, _, Q1} -> Q1;
                 _                 -> Q
             end;
        3 -> case yuzu_gw_guardian_queue:retry(A, I, Q) of
                 {ok, _, _, Q1}         -> Q1;
                 {error, not_in_flight} -> Q
             end;
        4 -> case yuzu_gw_guardian_queue:done(A, delivered, Q) of
                 {ok, Q1}               -> Q1;
                 {error, not_in_flight} -> Q
             end;
        5 -> case yuzu_gw_guardian_queue:agent_entries(A, Q) of
                 [{Id, _} | _] -> {ok, A, Q1} = yuzu_gw_guardian_queue:remove(Id, Q), Q1;
                 []            -> Q
             end
    end.

%%--------------------------------------------------------------------
%% F-2: an agent whose FIFO holds only removed entries is forgotten
%%--------------------------------------------------------------------

%% Entries 1, 2, 3 of one agent; 1 is sent and 3 is removed while it waits (two sessions' wake-ups
%% can enqueue one agent's entries out of order, and the TTL sweep removes the oldest first, so
%% the last-queued entry can be the one that expires). When 1 and 2 are delivered the FIFO holds
%% only the removed 3: the agent has nothing to offer and must be forgotten THEN, with its
%% tombstone, not when next/2 walks to it (next/2 returns no index on `empty', so the caller
%% would keep the agent).
an_agent_left_with_only_removed_entries_is_forgotten_when_its_last_send_ends_test() ->
    Q0 = put_all(a, [1, 2, 3], q()),
    {a, 1, 0, Q1} = take(0, Q0),
    {ok, a, Q2} = yuzu_gw_guardian_queue:remove(3, Q1),
    {a, 2, 0, Q3} = take(0, deliver(a, Q2)),
    Q4 = deliver(a, Q3),
    ?assertEqual(0, yuzu_gw_guardian_queue:size(Q4)),
    ?assertEqual({0, 0, 0}, {yuzu_gw_guardian_queue:agent_count(Q4),
                             yuzu_gw_guardian_queue:placed_count(Q4),
                             yuzu_gw_guardian_queue:internal_size(Q4)}),
    ?assertEqual(empty, yuzu_gw_guardian_queue:next(0, Q4)),
    %% the same when the last send is a retired one (a give-up keeps the failure count, and the
    %% agent goes with its entries)
    R0 = put_all(b, [1, 2], q()),
    {b, 1, 0, R1} = take(0, R0),
    {ok, b, R2} = yuzu_gw_guardian_queue:remove(2, R1),
    {ok, R3} = yuzu_gw_guardian_queue:done(b, retired, R2),
    ?assertEqual({0, 0, 0}, {yuzu_gw_guardian_queue:agent_count(R3),
                             yuzu_gw_guardian_queue:placed_count(R3),
                             yuzu_gw_guardian_queue:internal_size(R3)}).

%% A random run of put, next, retry, done and remove of ANY queued entry (the tail and the
%% middle too, which the run above only removes from the head), checking after EVERY step that the
%% index holds exactly the agents that have a live entry or a send in flight, and at the end,
%% after a drain of everything, that it holds nothing at all: no agent, no placement, no
%% tombstone. Several seeds, so a trace the first one misses is found by another.
a_random_run_with_removals_anywhere_never_keeps_an_agent_with_nothing_test_() ->
    [{"seed " ++ integer_to_list(Seed),
      fun() -> random_run_with_removals(Seed) end} || Seed <- lists:seq(1, 12)].

random_run_with_removals(Seed) ->
    rand:seed(exsss, {Seed, Seed * 7 + 1, Seed * 13 + 3}),
    {Q, Now} = lists:foldl(fun(I, {Acc, _}) ->
                               Acc1 = random_step_anywhere(I, Acc),
                               ok = assert_only_agents_with_something(Acc1),
                               {Acc1, I}
                           end, {q(), 0}, lists:seq(1, 1500)),
    %% the sends still in flight end first (an agent offers nothing while one is out)
    Settled = lists:foldl(fun(A, Acc) ->
                              case yuzu_gw_guardian_queue:done(A, delivered, Acc) of
                                  {ok, Acc1}             -> Acc1;
                                  {error, not_in_flight} -> Acc
                              end
                          end, Q, lists:seq(1, 8)),
    Drained = drain(Now + 1000000, Settled),
    ?assertEqual(0, yuzu_gw_guardian_queue:size(Drained)),
    ?assertEqual({0, 0, 0}, {yuzu_gw_guardian_queue:agent_count(Drained),
                             yuzu_gw_guardian_queue:placed_count(Drained),
                             yuzu_gw_guardian_queue:internal_size(Drained)}).

random_step_anywhere(I, Q) ->
    A = rand:uniform(8),
    case rand:uniform(6) of
        1 -> {_, Q1} = yuzu_gw_guardian_queue:put(A, {I, A}, 0, I, Q), Q1;
        2 -> {_, Q1} = yuzu_gw_guardian_queue:put(A, {I, A}, 0, I, Q), Q1;
        3 -> case yuzu_gw_guardian_queue:next(I, Q) of
                 {ok, _, _, _, Q1} -> Q1;
                 _                 -> Q
             end;
        4 -> case yuzu_gw_guardian_queue:retry(A, I, Q) of
                 {ok, _, _, Q1}         -> Q1;
                 {error, not_in_flight} -> Q
             end;
        5 -> case yuzu_gw_guardian_queue:done(A, case rand:uniform(2) of 1 -> delivered; 2 -> retired end, Q) of
                 {ok, Q1}               -> Q1;
                 {error, not_in_flight} -> Q
             end;
        6 -> case yuzu_gw_guardian_queue:agent_entries(A, Q) of
                 [] -> Q;
                 Entries ->
                     {Id, _} = lists:nth(rand:uniform(length(Entries)), Entries),
                     {ok, A, Q1} = yuzu_gw_guardian_queue:remove(Id, Q),
                     Q1
             end
    end.

assert_only_agents_with_something(Q) ->
    With = [A || A <- lists:seq(1, 8),
                 yuzu_gw_guardian_queue:agent_entries(A, Q) =/= []
                     orelse yuzu_gw_guardian_queue:agent_in_flight(A, Q) =/= none],
    ?assertEqual(length(With), yuzu_gw_guardian_queue:agent_count(Q)),
    ok.

%% Take and deliver everything, at a time past every backoff, until next/2 says `empty'.
drain(Now, Q) ->
    case yuzu_gw_guardian_queue:next(Now, Q) of
        {ok, Agent, _Id, _Attempts, Q1} ->
            {ok, Q2} = yuzu_gw_guardian_queue:done(Agent, delivered, Q1),
            drain(Now, Q2);
        {wait, _Due} ->
            erlang:error(drain_waits_past_every_due_time);
        empty ->
            Q
    end.
