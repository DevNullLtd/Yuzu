%%%-------------------------------------------------------------------
%%% @doc yuzu_gw_mem_reclaim: when a pass runs (the drop rule, min_gap_ms,
%%% the follow-up pass and when it waits for the count to settle, enabled =>
%%% false), what a pass does (collects the
%%% large processes; trims or reports why not), and that a failing count
%%% function or a bad configuration value never crashes the server.
%%%
%%% Every test starts its own server with interval_ms and trim_interval_ms
%%% out of reach and drives it by sending `tick' itself, then synchronises on
%%% sys:get_state/1, so nothing waits on a timer except the follow-up
%%% deadline tests, which wait (bounded) for the one timer they are about.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_mem_reclaim_tests).
-include_lib("eunit/include/eunit.hrl").

-define(NAME, yuzu_gw_mem_reclaim).
-define(OPTS, #{drop_fraction => 0.25, min_drop => 1000}).

%%%===================================================================
%%% decide/3 and validate/1: pure
%%%===================================================================

decide_test_() ->
    D = fun(N, Peak) -> yuzu_gw_mem_reclaim:decide(N, Peak, ?OPTS) end,
    [?_assertEqual(wait, D(0, 0)),
     ?_assertEqual(wait, D(100000, 100000)),
     %% a quarter of the peak but under min_drop
     ?_assertEqual(wait, D(1500, 2000)),
     %% min_drop but under a quarter
     ?_assertEqual(wait, D(95000, 100000)),
     ?_assertEqual(reclaim, D(70000, 100000)),
     ?_assertEqual(reclaim, D(0, 4000))].

validate_test_() ->
    V = fun yuzu_gw_mem_reclaim:validate/1,
    Defaults = V(#{}),
    [?_assertEqual(10000, maps:get(interval_ms, Defaults)),
     ?_assertEqual(30000, maps:get(followup_ms, Defaults)),
     ?_assertEqual(true, maps:get(enabled, Defaults)),
     ?_assertEqual(5000, maps:get(interval_ms, V(#{interval_ms => 5000}))),
     %% invalid values keep the default
     ?_assertEqual(10000, maps:get(interval_ms, V(#{interval_ms => 0}))),
     ?_assertEqual(10000, maps:get(interval_ms, V(#{interval_ms => "10"}))),
     ?_assertEqual(0.25, maps:get(drop_fraction, V(#{drop_fraction => 1.5}))),
     ?_assertEqual(1000, maps:get(min_drop, V(#{min_drop => -1}))),
     ?_assertEqual(true, maps:get(trim, V(#{trim => yes}))),
     ?_assert(is_function(maps:get(count_fun, V(#{count_fun => fun(_) -> 0 end})), 0)),
     %% an unknown key is dropped, a non-map gives the defaults
     ?_assertNot(is_map_key(bogus, V(#{bogus => 1}))),
     ?_assertEqual(maps:keys(Defaults), maps:keys(V(not_a_map)))].

settled_test_() ->
    S = fun yuzu_gw_mem_reclaim:settled/3,
    [%% too few readings for K
     ?_assertNot(S([20000], 2, 0.02)),
     ?_assertNot(S([20000, 20000], 2, 0.02)),
     ?_assert(S([20000, 20000, 20000], 2, 0.02)),
     %% within 2 % of the highest
     ?_assert(S([20000, 19700, 19800], 2, 0.02)),
     %% still climbing back after a drop
     ?_assertNot(S([20000, 15000, 4000], 2, 0.02)),
     %% a drain that stays at 0 is settled
     ?_assert(S([0, 0, 0], 2, 0.02)),
     %% K = 0: never settled (the follow-up runs on its timer instead)
     ?_assertNot(S([5], 0, 0.02))].

storm_test_() ->
    St = fun(T, Peak) -> yuzu_gw_mem_reclaim:storm(T, Peak, ?OPTS) end,
    [?_assertNot(St(0, 0)),
     %% under min_drop
     ?_assertNot(St(999, 2000)),
     %% min_drop but under a quarter of the peak
     ?_assertNot(St(1000, 100000)),
     ?_assert(St(5000, 5000)),
     ?_assert(St(25000, 100000))].

settle_validate_test_() ->
    V = fun yuzu_gw_mem_reclaim:validate/1,
    D = V(#{}),
    [?_assertEqual(2, maps:get(settle_ticks, D)),
     ?_assertEqual(0.02, maps:get(settle_fraction, D)),
     ?_assertEqual(90000, maps:get(followup_max_ms, D)),
     ?_assertEqual(32768, maps:get(followup_gc_min_bytes, D)),
     ?_assertEqual(2, maps:get(followup_passes, D)),
     ?_assertEqual(2, maps:get(followup_passes, V(#{followup_passes => -1}))),
     ?_assert(is_function(maps:get(turnover_fun, V(#{turnover_fun => fun() -> 0 end})), 1)),
     ?_assertEqual(0, maps:get(settle_fraction, V(#{settle_fraction => 0}))),
     ?_assertEqual(0.02, maps:get(settle_fraction, V(#{settle_fraction => 2}))),
     ?_assertEqual(2, maps:get(settle_ticks, V(#{settle_ticks => -1}))),
     ?_assertEqual(90000, maps:get(followup_max_ms, V(#{followup_max_ms => x})))].

%%%===================================================================
%%% The server
%%%===================================================================

server_test_() ->
    {foreach, fun setup/0, fun cleanup/1,
     [fun drop_runs_a_pass_and_a_followup/1,
      fun storm_followup_waits_for_the_climb/1,
      fun drain_followup_runs_once_settled/1,
      fun followup_not_before_followup_ms/1,
      fun unsettled_followup_runs_at_the_deadline/1,
      fun new_drop_replaces_a_pending_followup/1,
      fun followup_ms_zero_runs_no_followup/1,
      fun turnover_arms_the_settled_pass/1,
      fun small_turnover_arms_nothing/1,
      fun turnover_does_not_rearm_a_pending_followup/1,
      fun min_gap_holds_back_a_turnover/1,
      fun raising_turnover_fun_counts_zero/1,
      fun followup_uses_followup_gc_min_bytes/1,
      fun second_settled_pass_follows_the_first/1,
      fun followup_passes_zero_runs_no_followup/1,
      fun min_gap_holds_back_a_second_pass/1,
      fun ordinary_churn_runs_no_pass/1,
      fun raising_count_fun_keeps_the_peak/1,
      fun non_integer_count_is_a_count_error/1,
      fun pass_collects_large_processes/1,
      fun trim_disabled/1]}.

setup() ->
    stop_named(),
    %% cell 1: the agent count; cell 2: the turnover the next tick reads
    atomics:new(2, [{signed, true}]).

cleanup(_Counter) ->
    %% Looked up now, not remembered from setup (#336).
    stop_named().

stop_named() ->
    case whereis(?NAME) of
        undefined -> ok;
        Pid ->
            unlink(Pid),
            gen_server:stop(Pid, shutdown, 5000)
    end.

%% A count function reading the atomics cell: -1 raises, -2 is not an integer.
start(Counter, Opts) ->
    CountFun = fun() ->
                       case atomics:get(Counter, 1) of
                           -1 -> error(count_broken);
                           -2 -> not_a_count;
                           N -> N
                       end
               end,
    %% the turnover a tick reads is taken (reset to 0) when read; -1 raises
    TurnFun = fun(_Since) ->
                      case atomics:exchange(Counter, 2, 0) of
                          -1 -> error(turnover_broken);
                          T -> T
                      end
              end,
    {ok, Pid} = yuzu_gw_mem_reclaim:start_link(
                  maps:merge(#{interval_ms => 3600000, trim_interval_ms => 0,
                               followup_ms => 0, followup_max_ms => 3600000,
                               followup_passes => 1,
                               min_gap_ms => 0,
                               count_fun => CountFun, turnover_fun => TurnFun}, Opts)),
    unlink(Pid),
    Pid.

tick(Pid, Counter, N) ->
    atomics:put(Counter, 1, N),
    Pid ! tick,
    _ = sys:get_state(Pid),
    yuzu_gw_mem_reclaim:stats().

%% settle_ticks 0: the follow-up runs followup_ms after the first pass,
%% whatever the count does (the behaviour before the settle watch).
drop_runs_a_pass_and_a_followup(Counter) ->
    Pid = start(Counter, #{followup_ms => 50, settle_ticks => 0}),
    S1 = tick(Pid, Counter, 5000),
    S2 = tick(Pid, Counter, 0),
    S3 = wait_reclaims(2, 5000),
    [?_assertMatch(#{reclaims := 0, peak := 5000}, S1),
     ?_assertMatch(#{reclaims := 1, peak := 0,
                     last_result := #{agents := 0}}, S2),
     ?_assertMatch(#{reclaims := 2, peak := 0}, S3)].

%% A drop that turns into a reconnect storm: the first pass runs in the
%% trough; no follow-up while the count climbs back; the follow-up runs at
%% the first tick on which the last settle_ticks + 1 readings agree.
storm_followup_waits_for_the_climb(Counter) ->
    Pid = start(Counter, #{followup_ms => 1}),
    _ = tick(Pid, Counter, 20000),
    S1 = tick(Pid, Counter, 3000),      % trough: the first pass
    timer:sleep(2),                     % past followup_ms (1 ms)
    S2 = tick(Pid, Counter, 12000),     % climbing
    S3 = tick(Pid, Counter, 19900),     % nearly back
    S4 = tick(Pid, Counter, 20000),     % 12000, 19900, 20000 -> not settled
    S5 = tick(Pid, Counter, 20000),     % 19900, 20000, 20000 -> settled
    S6 = tick(Pid, Counter, 20000),     % nothing pending: no third pass
    [?_assertMatch(#{reclaims := 1, followups := 0, last_result := #{agents := 3000}}, S1),
     ?_assertMatch(#{reclaims := 1, followups := 0}, S2),
     ?_assertMatch(#{reclaims := 1, followups := 0}, S3),
     ?_assertMatch(#{reclaims := 1, followups := 0}, S4),
     ?_assertMatch(#{reclaims := 2, followups := 1, followup := none,
                     last_result := #{agents := 20000}}, S5),
     ?_assertMatch(#{reclaims := 2, followups := 1}, S6)].

%% A drain that stays down settles at once: the follow-up runs settle_ticks
%% ticks after the pass.
drain_followup_runs_once_settled(Counter) ->
    Pid = start(Counter, #{followup_ms => 1}),
    _ = tick(Pid, Counter, 5000),
    S1 = tick(Pid, Counter, 0),
    timer:sleep(2),
    S2 = tick(Pid, Counter, 0),
    S3 = tick(Pid, Counter, 0),
    [?_assertMatch(#{reclaims := 1, followups := 0}, S1),
     ?_assertMatch(#{reclaims := 1, followups := 0}, S2),
     ?_assertMatch(#{reclaims := 2, followups := 1}, S3)].

%% Settled is not enough: the follow-up waits for followup_ms too.
followup_not_before_followup_ms(Counter) ->
    Pid = start(Counter, #{followup_ms => 3600000}),
    _ = tick(Pid, Counter, 5000),
    _ = tick(Pid, Counter, 0),
    S = lists:last([tick(Pid, Counter, 0) || _ <- lists:seq(1, 5)]),
    [?_assertMatch(#{reclaims := 1, followups := 0, followup := #{}}, S)].

%% A count that never settles still gets its follow-up at followup_max_ms.
unsettled_followup_runs_at_the_deadline(Counter) ->
    Pid = start(Counter, #{followup_ms => 1, followup_max_ms => 50}),
    _ = tick(Pid, Counter, 20000),
    _ = tick(Pid, Counter, 3000),
    _ = tick(Pid, Counter, 9000),
    _ = tick(Pid, Counter, 14000),
    S = wait_reclaims(2, 5000),
    [?_assertMatch(#{reclaims := 2, followups := 1, followup := none}, S)].

%% A second count-triggered pass while a follow-up is pending replaces it:
%% the first deadline is stale and runs nothing; the new one runs once.
new_drop_replaces_a_pending_followup(Counter) ->
    Pid = start(Counter, #{followup_ms => 1, followup_max_ms => 100,
                           settle_ticks => 5}),
    _ = tick(Pid, Counter, 20000),
    _ = tick(Pid, Counter, 3000),        % pass 1, deadline A
    _ = tick(Pid, Counter, 20000),       % the peak is back
    S1 = tick(Pid, Counter, 2000),       % pass 2, deadline B replaces A
    S2 = wait_reclaims(3, 5000),
    timer:sleep(150),                    % past both deadlines
    S3 = yuzu_gw_mem_reclaim:stats(),
    [?_assertMatch(#{reclaims := 2, followups := 0}, S1),
     ?_assertMatch(#{reclaims := 3, followups := 1}, S2),
     ?_assertMatch(#{reclaims := 3, followups := 1, followup := none}, S3)].

followup_ms_zero_runs_no_followup(Counter) ->
    Pid = start(Counter, #{followup_ms => 0, followup_max_ms => 10}),
    _ = tick(Pid, Counter, 5000),
    S1 = tick(Pid, Counter, 0),
    _ = [tick(Pid, Counter, 0) || _ <- lists:seq(1, 4)],
    timer:sleep(30),
    S2 = yuzu_gw_mem_reclaim:stats(),
    [?_assertMatch(#{reclaims := 1, followup := none}, S1),
     ?_assertMatch(#{reclaims := 1, followups := 0}, S2)].

%% A storm the ticks never saw as a drop: the count is the same on both
%% sides, but 5,000 agents registered in between. No pass at once; the
%% settled pass runs once the count has held for settle_ticks ticks.
turnover_arms_the_settled_pass(Counter) ->
    Pid = start(Counter, #{followup_ms => 1}),
    _ = tick(Pid, Counter, 5000),
    S1 = turn_tick(Pid, Counter, 5000, 5000),
    timer:sleep(2),
    S2 = tick(Pid, Counter, 5000),
    S3 = tick(Pid, Counter, 5000),
    [?_assertMatch(#{reclaims := 0, turnover_arms := 1, followup := #{}}, S1),
     ?_assertMatch(#{reclaims := 0, followups := 0}, S2),
     ?_assertMatch(#{reclaims := 1, followups := 1, followup := none,
                     last_result := #{agents := 5000}}, S3)].

%% Ordinary churn: under a quarter of the peak.
small_turnover_arms_nothing(Counter) ->
    Pid = start(Counter, #{followup_ms => 1}),
    _ = tick(Pid, Counter, 100000),
    S = turn_tick(Pid, Counter, 100000, 5000),
    [?_assertMatch(#{reclaims := 0, turnover_arms := 0, followup := none}, S)].

%% While a follow-up is pending, more turnover (the storm still going) does
%% not re-arm it: the settle watch keeps its readings.
turnover_does_not_rearm_a_pending_followup(Counter) ->
    Pid = start(Counter, #{followup_ms => 1}),
    _ = tick(Pid, Counter, 20000),
    _ = turn_tick(Pid, Counter, 20000, 20000),
    S = turn_tick(Pid, Counter, 20000, 20000),
    [?_assertMatch(#{turnover_arms := 1, followup := #{counts := [20000, 20000]}}, S)].

min_gap_holds_back_a_turnover(Counter) ->
    Pid = start(Counter, #{min_gap_ms => 3600000}),
    _ = tick(Pid, Counter, 5000),
    _ = yuzu_gw_mem_reclaim:reclaim_now(),          % a pass just ran
    S = turn_tick(Pid, Counter, 5000, 5000),
    [?_assertMatch(#{reclaims := 1, turnover_arms := 0, followup := none}, S)].

raising_turnover_fun_counts_zero(Counter) ->
    Pid = start(Counter, #{}),
    _ = tick(Pid, Counter, 5000),
    S = turn_tick(Pid, Counter, 5000, -1),
    [?_assert(is_process_alive(Pid)),
     ?_assertMatch(#{reclaims := 0, turnover_arms := 0, peak := 5000}, S)].

%% The settled pass collects at followup_gc_min_bytes, not gc_min_bytes.
followup_uses_followup_gc_min_bytes(Counter) ->
    Self = self(),
    Big = spawn(fun() -> _ = lists:seq(1, 200000), Self ! grown,
                         receive stop -> ok end end),
    receive grown -> ok end,
    {memory, Before} = erlang:process_info(Big, memory),
    Pid = start(Counter, #{followup_ms => 1, gc_min_bytes => 1 bsl 40,
                           followup_gc_min_bytes => 65536}),
    _ = tick(Pid, Counter, 5000),
    _ = turn_tick(Pid, Counter, 5000, 5000),
    timer:sleep(2),
    _ = tick(Pid, Counter, 5000),
    S = tick(Pid, Counter, 5000),
    {memory, After} = erlang:process_info(Big, memory),
    Big ! stop,
    [?_assertMatch(#{followups := 1, last_result := #{gc_processes := N}} when N >= 1, S),
     ?_assert(After < Before div 4)].

%% followup_passes 2: the first settled pass arms a second, which waits for
%% followup_ms and settle_ticks again from the first pass's end; then none.
second_settled_pass_follows_the_first(Counter) ->
    Pid = start(Counter, #{followup_ms => 1, followup_passes => 2}),
    _ = tick(Pid, Counter, 5000),
    _ = turn_tick(Pid, Counter, 5000, 5000),
    timer:sleep(2),
    _ = tick(Pid, Counter, 5000),
    S1 = tick(Pid, Counter, 5000),           % first settled pass
    timer:sleep(2),
    S2 = tick(Pid, Counter, 5000),           % 2 readings since: not yet
    S3 = tick(Pid, Counter, 5000),           % second settled pass
    S4 = lists:last([tick(Pid, Counter, 5000) || _ <- lists:seq(1, 4)]),
    [?_assertMatch(#{reclaims := 1, followups := 1,
                     followup := #{left := 1, counts := [5000]}}, S1),
     ?_assertMatch(#{reclaims := 1, followups := 1}, S2),
     ?_assertMatch(#{reclaims := 2, followups := 2, followup := none}, S3),
     ?_assertMatch(#{reclaims := 2, followups := 2, followup := none}, S4)].

followup_passes_zero_runs_no_followup(Counter) ->
    Pid = start(Counter, #{followup_ms => 1, followup_passes => 0}),
    _ = tick(Pid, Counter, 5000),
    S1 = tick(Pid, Counter, 0),              % the drop pass
    timer:sleep(2),
    S2 = lists:last([tick(Pid, Counter, 0) || _ <- lists:seq(1, 4)]),
    [?_assertMatch(#{reclaims := 1, followup := none}, S1),
     ?_assertMatch(#{reclaims := 1, followups := 0}, S2)].

turn_tick(Pid, Counter, N, Turnover) ->
    atomics:put(Counter, 2, Turnover),
    tick(Pid, Counter, N).

min_gap_holds_back_a_second_pass(Counter) ->
    Pid = start(Counter, #{min_gap_ms => 3600000}),
    _ = tick(Pid, Counter, 5000),
    S1 = tick(Pid, Counter, 0),
    _ = tick(Pid, Counter, 5000),
    S2 = tick(Pid, Counter, 0),
    %% the second drop is held back; the peak it is measured from is kept
    [?_assertMatch(#{reclaims := 1}, S1),
     ?_assertMatch(#{reclaims := 1, peak := 5000}, S2)].

ordinary_churn_runs_no_pass(Counter) ->
    Pid = start(Counter, #{}),
    _ = tick(Pid, Counter, 100000),
    S = tick(Pid, Counter, 95000),
    [?_assertMatch(#{reclaims := 0, peak := 100000}, S)].

raising_count_fun_keeps_the_peak(Counter) ->
    Pid = start(Counter, #{}),
    _ = tick(Pid, Counter, 5000),
    S1 = tick(Pid, Counter, -1),
    S2 = tick(Pid, Counter, -1),
    %% a raising count is not a drop to 0: no pass, the peak is kept
    [?_assert(is_process_alive(Pid)),
     ?_assertMatch(#{reclaims := 0, peak := 5000, count_errors := 1}, S1),
     ?_assertMatch(#{reclaims := 0, peak := 5000, count_errors := 2}, S2)].

non_integer_count_is_a_count_error(Counter) ->
    Pid = start(Counter, #{}),
    _ = tick(Pid, Counter, 5000),
    S = tick(Pid, Counter, -2),
    %% reclaim_now still collects, reports agents as undefined, keeps the peak
    R = yuzu_gw_mem_reclaim:reclaim_now(),
    [?_assertMatch(#{reclaims := 0, peak := 5000, count_errors := 1}, S),
     ?_assertMatch(#{agents := undefined}, R),
     ?_assertMatch(#{reclaims := 1, peak := 5000, count_errors := 2},
                   yuzu_gw_mem_reclaim:stats())].

pass_collects_large_processes(Counter) ->
    Self = self(),
    %% a process left holding a few MB of garbage
    Big = spawn(fun() -> _ = lists:seq(1, 200000), Self ! grown,
                         receive stop -> ok end end),
    receive grown -> ok end,
    {memory, Before} = erlang:process_info(Big, memory),
    _ = start(Counter, #{gc_min_bytes => 65536}),
    atomics:put(Counter, 1, 7),
    R = yuzu_gw_mem_reclaim:reclaim_now(),
    {memory, After} = erlang:process_info(Big, memory),
    Big ! stop,
    [?_assert(Before > 1000000),
     ?_assert(After < Before div 4),
     ?_assertMatch(#{agents := 7, gc_processes := N} when N >= 1, R),
     ?_assert(lists:member(maps:get(trim, R), [0, 1, unsupported, nif_not_loaded])),
     ?_assertMatch(#{reclaims := 1, peak := 7}, yuzu_gw_mem_reclaim:stats())].

trim_disabled(Counter) ->
    _ = start(Counter, #{trim => false}),
    R = yuzu_gw_mem_reclaim:reclaim_now(),
    [?_assertMatch(#{trim := disabled}, R),
     ?_assertMatch(#{trims := 0, trim_warned := false}, yuzu_gw_mem_reclaim:stats())].

%% enabled => false arms no timer: with a 10 ms interval, an enabled server
%% would call its count function within the window.
disabled_arms_no_timer_test() ->
    stop_named(),
    Self = self(),
    {ok, Pid} = yuzu_gw_mem_reclaim:start_link(
                  #{enabled => false, interval_ms => 10, trim_interval_ms => 10,
                    count_fun => fun() -> Self ! counted, 0 end}),
    unlink(Pid),
    try
        Counted = receive counted -> true after 300 -> false end,
        ?assertNot(Counted),
        ?assertMatch(#{reclaims := 0, trims := 0}, yuzu_gw_mem_reclaim:stats())
    after
        stop_named()
    end.

%% The control for the test above: the same server enabled does count.
enabled_counts_test() ->
    stop_named(),
    Self = self(),
    {ok, Pid} = yuzu_gw_mem_reclaim:start_link(
                  #{interval_ms => 10, trim_interval_ms => 0,
                    count_fun => fun() -> Self ! counted, 0 end}),
    unlink(Pid),
    try
        ?assert(receive counted -> true after 5000 -> false end)
    after
        stop_named(),
        flush_counted()
    end.

flush_counted() ->
    receive counted -> flush_counted() after 0 -> ok end.

wait_reclaims(N, Timeout) ->
    Deadline = erlang:monotonic_time(millisecond) + Timeout,
    wait_reclaims_until(N, Deadline).

wait_reclaims_until(N, Deadline) ->
    S = yuzu_gw_mem_reclaim:stats(),
    case maps:get(reclaims, S) >= N orelse erlang:monotonic_time(millisecond) > Deadline of
        true -> S;
        false -> timer:sleep(10), wait_reclaims_until(N, Deadline)
    end.
