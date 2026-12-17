%%%-------------------------------------------------------------------
%%% @doc EUnit tests for the hold and replay signals the gateway sends its agents
%%% (plan v2 3.2 to 3.5, 3.11): the tick of yuzu_gw_guardian_signal driven with a
%%% synthetic clock and a gate reading, over the real hold table and the real
%%% registry, so no test waits for a timer.
%%%
%%% An agent's session is a spy process registered as its session: it hands every
%%% guardian_signal cast to the test as {sig, AgentId, Signal, Resent}. The upstream
%%% process is not involved (the tests that need it, for the gate it reads, are in
%%% yuzu_gw_guardian_forward_tests). Time is the first argument of tick/3 and of the
%%% store's own calls, so the 60 s, 35 s, 5 s and 45 s of the plan are exact values here.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_guardian_signal_tests).
-include_lib("eunit/include/eunit.hrl").

-export([spy/2, spy/3, handle_telemetry/4]).

-define(SEC, 1000).
-define(OPEN, open()).
%% no reservation bound in reach: only the per-tick pace limits
-define(WIDE, wide()).
-define(CNT, yuzu_gw_gs_counters).

guardian_signal_test_() ->
    {foreach,
     fun setup/0,
     fun cleanup/1,
     [
      {"FLIPPED (UP-19): hold: sent on the first tick that finds the agent owed, again every 60 s with no cap, until the agent answers held",
       fun hold_once_then_every_minute_five_at_most/0},
      {"CH-14: the first hold of every row is sent by the call that made it, and an acknowledged row is never renewed",
       {timeout, 120, fun ch14_the_marker_sends_the_first_hold/0}},
      {"CH-19 variant B: the first five holds are lost, a sixth and a seventh follow within 60 s each, and holds stop after held",
       {timeout, 120, fun ch19_b_the_hold_goes_on_until_the_agent_answers/0}},
      {"a hold carries a new id each time, the row names the current one, and a stale or foreign acknowledgement changes nothing",
       fun the_row_names_the_current_hold/0},
      {"hold: none for a give-up that is not owed (too_large, rejected, poison, unavailable)",
       fun no_hold_for_a_definite_fault/0},
      {"hold: none once the agent is sent its replay, and a hold goes to the agent that is still waiting",
       fun hold_goes_to_the_agents_that_wait/0},
      {"replay: only when the gate is open, and the row becomes replayed",
       fun replay_only_when_the_gate_opens/0},
      {"replay: waits for NotBeforeMs, and holds the agent meanwhile",
       fun replay_honours_not_before/0},
      {"replay: paced, at most 200 new agents a tick, oldest first",
       fun replay_is_paced_oldest_first/0},
      {"replay: held plus reserved never passes half the entry cap or half the byte budget",
       fun reservation_bounds_the_replays/0},
      {"replay: a reservation ends after 5 s without a frame, at most 45 s after the replay, or with the row",
       fun reservation_release/0},
      {"replay: a frame admitted after it answers it, one already in flight does not, the row stays replayed",
       fun a_frame_after_the_replay_answers_it/0},
      {"replay: silence for 35 s sends it again with no backoff; the third silent replay deletes the row and counts it",
       fun silence_retries_then_ends_the_row/0},
      {"replay: an answer resets the silent count",
       fun an_answer_resets_the_silent_count/0},
      {"plan v3 row 15: an agent with no session keeps its row and reserves nothing; the row goes after 120 s of unbroken absence, counted",
       fun an_absent_session_keeps_the_row_for_120_s/0},
      {"plan v3 row 15: the absence clock restarts when the session comes back",
       fun the_absence_clock_restarts_when_the_session_returns/0},
      {"plan v3 row 15: the reaper deletes only the row it read",
       fun the_reaper_deletes_only_the_row_it_read/0},
      {"plan v3 2.1: every signal carries the session id of the row",
       fun a_signal_carries_the_rows_session/0},
      {"replay: a process that restarted adopts the replayed rows and still asks the silent agent again",
       fun restart_adopts_replayed_rows/0},
      {"the owed gauge falls: replay, silence, session end and sweep each take a row out of it",
       fun the_owed_count_falls/0},
      {"S2 (reduced): hundreds of owed agents replay through the reservation without the hold ever passing the mark",
       {timeout, 120, fun s2_many_agents_replay_under_the_mark/0}},
      {"a frame of an agent with no replay in the air changes nothing",
       fun note_frame_is_free_for_other_agents/0},
      {"CH-15 (i): a row re-marked after the third silent replay was read is not deleted",
       fun ch15_silent_end_keeps_a_re_marked_row/0},
      {"CH-15 (ii): a row re-marked while the replay finds no session is not deleted",
       fun ch15_replay_no_session_keeps_a_re_marked_row/0},
      {"CH-15 (iii): a row re-marked while the hold finds no session is not deleted",
       fun ch15_hold_no_session_keeps_a_re_marked_row/0},
      {"sre-8: a lone owed agent is signalled while the owed count cache reads 0",
       fun a_lone_owed_agent_is_signalled_when_the_cache_reads_zero/0}
     ]}.

%%%===================================================================
%%% Fixture
%%%===================================================================

setup() ->
    {ok, _} = application:ensure_all_started(telemetry),
    ok = yuzu_gw_test_registry:ensure(),
    [application:unset_env(yuzu_gw, K) || K <- [guardian_hold_max, guardian_hold_max_bytes]],
    Test = self(),
    Owner = spawn(fun() ->
        yuzu_gw_guardian_store:delete_table(),
        ok = yuzu_gw_guardian_store:ensure_table(),
        Test ! {owner_ready, self()},
        receive stop -> ok end
    end),
    receive {owner_ready, Owner} -> ok after 5000 -> erlang:error(owner_not_ready) end,
    new_counters(),
    Id = {?MODULE, erlang:unique_integer([positive])},
    ok = telemetry:attach_many(Id, [[yuzu, gw, guardian, signal_unanswered],
                                    [yuzu, gw, guardian, replay_reserved],
                                    [yuzu, gw, guardian, owed_dropped]],
                               fun ?MODULE:handle_telemetry/4, undefined),
    #{owner => Owner, handler => Id, sessions => ets:new(?MODULE, [public, set])}.

cleanup(#{owner := Owner, handler := Id, sessions := Sessions}) ->
    telemetry:detach(Id),
    [begin ok = yuzu_gw_registry:deregister_agent(A), P ! stop end
     || {A, P} <- ets:tab2list(Sessions)],
    ets:delete(Sessions),
    Owner ! stop,
    MRef = monitor(process, Owner),
    receive {'DOWN', MRef, process, Owner, _} -> ok after 5000 -> ok end,
    yuzu_gw_guardian_store:delete_table(),
    catch ets:delete(?CNT),
    [application:unset_env(yuzu_gw, K) || K <- [guardian_hold_max, guardian_hold_max_bytes]],
    ok.

new_counters() ->
    catch ets:delete(?CNT),
    ?CNT = ets:new(?CNT, [named_table, public, set]),
    ok.

handle_telemetry([yuzu, gw, guardian, signal_unanswered], #{count := N}, _Meta, _) ->
    ets:update_counter(?CNT, unanswered, N, {unanswered, 0}),
    ok;
handle_telemetry([yuzu, gw, guardian, replay_reserved], #{agents := N}, _Meta, _) ->
    ets:insert(?CNT, {reserved, N}),
    ok;
handle_telemetry([yuzu, gw, guardian, owed_dropped], #{count := N}, #{reason := Why}, _) ->
    ets:update_counter(?CNT, {dropped, Why}, N, {{dropped, Why}, 0}),
    ok.

unanswered() -> ets_get(unanswered).
dropped(Why) -> ets_get({dropped, Why}).
reserved_gauge() -> ets_get(reserved).
ets_get(K) -> case ets:lookup(?CNT, K) of [{K, V}] -> V; [] -> 0 end.

%% A live session for Agent: a spy that hands the test every signal it is cast.
session(Agent) ->
    session(Agent, 0).

%% A live session whose spy loses the first Drop casts.
session(Agent, Drop) ->
    Sessions = hd([T || T <- ets:all(), ets:info(T, name) =:= ?MODULE]),
    Pid = spawn(?MODULE, spy, [self(), Agent, Drop]),
    ok = yuzu_gw_registry:register_agent(Agent, Pid, <<"s-", Agent/binary>>, [], <<>>),
    true = ets:insert(Sessions, {Agent, Pid}),
    Pid.

spy(Test, Agent) ->
    spy(Test, Agent, 0).

%% A spy that drops the first Drop casts it is sent (a channel that loses them) and hands the
%% test every later one: {sig, Agent, Signal, Resent}, then {sig_detail, Agent, Signal, Id,
%% RowSession}. `{casts, From}' answers with how many casts it has been sent, dropped or not
%% (in order after them, so it is a barrier).
spy(Test, Agent, Drop) ->
    spy(Test, Agent, Drop, 0).

spy(Test, Agent, Drop, Seen) ->
    receive
        {'$gen_cast', {guardian_signal, Signal, Id, Resent, RowSession}} when Seen >= Drop ->
            Test ! {sig, Agent, Signal, Resent},
            Test ! {sig_detail, Agent, Signal, Id, RowSession},
            spy(Test, Agent, Drop, Seen + 1);
        {'$gen_cast', {guardian_signal, _Signal, _Id, _Resent, _RowSession}} ->
            spy(Test, Agent, Drop, Seen + 1);
        {casts, From} ->
            From ! {casts, Seen},
            spy(Test, Agent, Drop, Seen);
        stop ->
            ok
    end.

agent(I) -> iolist_to_binary(["sig-agent-", integer_to_list(I)]).

%% Every signal sent so far, in order, as {Agent, Signal, Resent}. A cast to a spy is
%% handed to the test before this runs only if the spy has run, so a barrier first.
signals() ->
    timer:sleep(1),
    flush().

flush() ->
    receive {sig, A, S, R} -> [{A, S, R} | flush()];
            {sig_detail, _, _, _, _} -> flush()
    after 20 -> [] end.

%% What the signals carried, in order, as {Agent, Signal, Id, RowSession}.
details() ->
    timer:sleep(1),
    receive_details().

receive_details() ->
    receive {sig_detail, A, S, Id, RS} -> [{A, S, Id, RS} | receive_details()];
            {sig, _, _, _} -> receive_details()
    after 20 -> [] end.

%% The session ids the signals carried, in order, as {Agent, RowSession}.
row_sessions() ->
    [{A, RS} || {A, _, _, RS} <- details()].

%% How many casts the spy of Agent has been sent, dropped or delivered.
casts(Pid) ->
    Pid ! {casts, self()},
    receive {casts, N} -> N after 5000 -> error(spy_silent) end.

tick(Now, Gate, Sig) -> yuzu_gw_guardian_signal:tick(Now, Gate, Sig).

open() -> #{held => 0, bytes => 0, max => 250000, max_bytes => 268435456}.
wide() -> #{held => 0, bytes => 0, max => 100000000, max_bytes => 1 bsl 50}.

owed(A) -> yuzu_gw_guardian_store:owed(A).
state_of(A) -> case owed(A) of none -> none; #{state := S} -> S end.

%%%===================================================================
%%% hold
%%%===================================================================

hold_once_then_every_minute_five_at_most() ->
    _ = session(agent(1)),
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), 0),
    S0 = yuzu_gw_guardian_signal:new(),
    S1 = tick(1 * ?SEC, closed, S0),
    ?assertEqual([{agent(1), hold, false}], signals()),
    %% not again inside the minute, however often the tick runs
    S2 = lists:foldl(fun(T, S) -> tick(T * ?SEC, closed, S) end, S1, lists:seq(2, 60)),
    ?assertEqual([], signals()),
    %% 60 s after the first, the second (resent), and so on: there is no sixth that never goes
    {S3, Sent} = lists:foldl(fun(T, {S, N}) ->
                                 S9 = tick(T * ?SEC, closed, S),
                                 {S9, N + length(signals())}
                             end, {S2, 0}, lists:seq(61, 721)),
    ?assertEqual(11, Sent),
    ?assertMatch(#{state := owed}, owed(agent(1))),
    %% every one of them has its own id and the row names the last
    %% the agent's `held' for the current hold ends it
    #{hold_id := Current} = owed(agent(1)),
    {ok, _} = yuzu_gw_guardian_store:ack_hold(agent(1), Current),
    _ = lists:foldl(fun(T, S) -> tick(T * ?SEC, closed, S) end, S3, lists:seq(722, 1500, 30)),
    ?assertEqual([], signals()),
    ?assertMatch(#{state := owed, hold_acked := true}, owed(agent(1))).

no_hold_for_a_definite_fault() ->
    Agents = [agent(I) || I <- lists:seq(1, 5)],
    [session(A) || A <- Agents],
    [ok = yuzu_gw_guardian:give_up(A, R)
     || {A, R} <- lists:zip(lists:sublist(Agents, 4), [too_large, rejected, poison, unavailable])],
    ?assertEqual(0, yuzu_gw_guardian_store:owed_count()),
    ?assertEqual([], signals()),
    %% the fifth is a returned give-up: the one agent that is held, by the call that made its
    %% row; the tick a second later has nothing to add
    ok = yuzu_gw_guardian:give_up(lists:last(Agents), ttl),
    ?assertEqual([{lists:last(Agents), hold, false}], signals()),
    _ = tick(erlang:monotonic_time(millisecond) + ?SEC, closed, yuzu_gw_guardian_signal:new()),
    ?assertEqual([], signals()).

%% An owed agent is held while it waits for its replay; one that is sent its replay in the
%% tick is not also sent a hold.
hold_goes_to_the_agents_that_wait() ->
    [session(agent(I)) || I <- [1, 2]],
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), 0),
    ok = yuzu_gw_guardian_store:mark_owed(agent(2), 10),
    %% one replay's room only: a tiny entry cap (half of it holds one tail)
    Gate = (open())#{max => 2 * 384 + 1},
    _ = tick(?SEC, Gate, yuzu_gw_guardian_signal:new()),
    ?assertEqual([{agent(1), replay, false}, {agent(2), hold, false}], lists:sort(signals())).

%%%===================================================================
%%% replay: gate, not-before, pacing, reservation
%%%===================================================================

replay_only_when_the_gate_opens() ->
    _ = session(agent(1)),
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), 0),
    S1 = tick(?SEC, closed, yuzu_gw_guardian_signal:new()),
    ?assertEqual([{agent(1), hold, false}], signals()),
    ?assertEqual(owed, state_of(agent(1))),
    ?assertEqual(0, yuzu_gw_guardian_signal:reserved(S1)),
    S2 = tick(2 * ?SEC, ?OPEN, S1),
    ?assertEqual([{agent(1), replay, false}], signals()),
    ?assertEqual(asked, state_of(agent(1))),
    ?assertMatch(#{last_round_ms := 2000}, owed(agent(1))),
    ?assertEqual(1, yuzu_gw_guardian_signal:reserved(S2)),
    ?assertEqual(1, reserved_gauge()),
    %% it is not sent again while it waits
    _ = tick(3 * ?SEC, ?OPEN, S2),
    ?assertEqual([], signals()).

replay_honours_not_before() ->
    _ = session(agent(1)),
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), 0),
    {ok, _} = yuzu_gw_guardian_store:set_replayed(agent(1), 100),
    %% given up again 5 s after its replay: the same episode, round 1, held back 60 s
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), 5000),
    ?assertMatch(#{state := owed, rounds := 1, not_before_ms := 65000}, owed(agent(1))),
    S0 = yuzu_gw_guardian_signal:new(),
    S1 = tick(64 * ?SEC, ?OPEN, S0),
    ?assertEqual([{agent(1), hold, false}], signals()),
    ?assertEqual(owed, state_of(agent(1))),
    _ = tick(65 * ?SEC, ?OPEN, S1),
    ?assertEqual([{agent(1), replay, false}], signals()),
    ?assertEqual(asked, state_of(agent(1))).

replay_is_paced_oldest_first() ->
    N = 450,
    [session(agent(I)) || I <- lists:seq(1, N)],
    %% agent(I) has been owed since I ms: agent(1) is the oldest
    [ok = yuzu_gw_guardian_store:mark_owed(agent(I), I) || I <- lists:seq(1, N)],
    S0 = yuzu_gw_guardian_signal:new(),
    S1 = tick(?SEC, ?WIDE, S0),
    First = [A || {A, replay, _} <- signals()],
    ?assertEqual(200, length(First)),
    ?assertEqual(lists:sort([agent(I) || I <- lists:seq(1, 200)]), lists:sort(First)),
    ?assertEqual(250, yuzu_gw_guardian_store:owed_count()),
    S2 = tick(2 * ?SEC, ?WIDE, S1),
    ?assertEqual(200, length([x || {_, replay, _} <- signals()])),
    _ = tick(3 * ?SEC, ?WIDE, S2),
    ?assertEqual(50, length([x || {_, replay, _} <- signals()])),
    ?assertEqual(0, yuzu_gw_guardian_store:owed_count()).

%% Each replaying agent reserves a full tail: 384 entries and 768 KiB. With the hold
%% already holding some, the room is what is left under half of each bound.
reservation_bounds_the_replays() ->
    [session(agent(I)) || I <- lists:seq(1, 40)],
    [ok = yuzu_gw_guardian_store:mark_owed(agent(I), I) || I <- lists:seq(1, 40)],
    E = yuzu_gw_guardian_signal:reserve_entries(),
    B = yuzu_gw_guardian_signal:reserve_bytes(),
    ?assertEqual({384, 786432}, {E, B}),
    S0 = yuzu_gw_guardian_signal:new(),
    %% by entries: half of 10 * 384 + 100, less 100 held, is 10 tails minus a bit: 4 of them
    ByEntries = #{held => 100, bytes => 0, max => 10 * 384 + 100 + 100, max_bytes => 1 bsl 40},
    S1 = tick(?SEC, ByEntries, S0),
    ?assertEqual(5, length([x || {_, replay, _} <- signals()])),
    ?assert(100 + 5 * E =< maps:get(max, ByEntries) div 2),
    ?assert(100 + 6 * E > maps:get(max, ByEntries) div 2),
    %% a second tick finds the room used by the reservations
    S2 = tick(2 * ?SEC, ByEntries, S1),
    ?assertEqual([], signals()),
    ?assertEqual(5, yuzu_gw_guardian_signal:reserved(S2)),
    %% by bytes: an 8 MiB budget has room for 5 tails (half is 4 MiB), none if 4 MiB are held
    ByBytes = #{held => 0, bytes => 0, max => 250000, max_bytes => 8388608},
    S3 = tick(3 * ?SEC, ByBytes, yuzu_gw_guardian_signal:new()),
    ?assertEqual(5, length([x || {_, replay, _} <- signals()])),
    ?assertEqual(5, yuzu_gw_guardian_signal:reserved(S3)),
    Full = #{held => 0, bytes => 4194304, max => 250000, max_bytes => 8388608},
    S4 = tick(4 * ?SEC, Full, yuzu_gw_guardian_signal:new()),
    ?assertEqual([], [x || {_, replay, _} <- signals()]),
    ?assertEqual(0, yuzu_gw_guardian_signal:reserved(S4)).

reservation_release() ->
    [session(agent(I)) || I <- [1, 2, 3]],
    [ok = yuzu_gw_guardian_store:mark_owed(agent(I), I) || I <- [1, 2, 3]],
    Sent = 10 * ?SEC,
    S1 = tick(Sent, ?OPEN, yuzu_gw_guardian_signal:new()),
    ?assertEqual(3, length([x || {_, replay, _} <- signals()])),
    ?assertEqual(3, yuzu_gw_guardian_signal:reserved(S1)),
    %% 4.999 s later nothing is released; at 5 s with no frame all three are
    ?assertEqual(3, yuzu_gw_guardian_signal:reserved(tick(Sent + 4999, ?OPEN, S1))),
    S2 = tick(Sent + 5000, ?OPEN, S1),
    ?assertEqual(0, yuzu_gw_guardian_signal:reserved(S2)),
    ?assertEqual(0, reserved_gauge()),
    [true = yuzu_gw_guardian_store:delete_owed(owed(agent(I))) || I <- [1, 2, 3]],
    %% an agent that sends a frame every 4 s keeps its reservation, to 45 s after the replay
    _ = session(agent(4)),
    ok = yuzu_gw_guardian_store:mark_owed(agent(4), 1),
    T0 = 100 * ?SEC,
    Mark = yuzu_gw_guardian_store:last_seq(),
    S3 = tick(T0, ?OPEN, yuzu_gw_guardian_signal:new()),
    ?assertEqual([{agent(4), replay, false}], signals()),
    Last = lists:foldl(
             fun(At, S) ->
                 %% the frame at At, then a tick a moment before the reservation would idle out
                 S10 = yuzu_gw_guardian_signal:note_frame(agent(4), Mark + 1, T0 + At, S),
                 ?assertEqual(1, yuzu_gw_guardian_signal:reserved(
                                   tick(T0 + At + 4999, ?OPEN, S10))),
                 S10
             end, S3, [4000, 8000, 12000, 16000, 20000, 24000, 28000, 32000, 36000, 40000]),
    %% the last frame was at 40 s: its 5 s end at 45 s, the bound of the replay too
    ?assertEqual(0, yuzu_gw_guardian_signal:reserved(tick(T0 + 45000, ?OPEN, Last))),
    %% a frame at 44 s alone would keep it to 49 s, but the replay's 45 s bound ends it
    Late = yuzu_gw_guardian_signal:note_frame(agent(4), Mark + 1, T0 + 44000, S3),
    ?assertEqual(1, yuzu_gw_guardian_signal:reserved(tick(T0 + 44999, ?OPEN, Late))),
    ?assertEqual(0, yuzu_gw_guardian_signal:reserved(tick(T0 + 45000, ?OPEN, Late))),
    %% the row going away releases it at once
    true = yuzu_gw_guardian_store:delete_owed(owed(agent(4))),
    _ = session(agent(5)),
    ok = yuzu_gw_guardian_store:mark_owed(agent(5), 1),
    S6 = tick(200 * ?SEC, ?OPEN, yuzu_gw_guardian_signal:new()),
    ?assertEqual(1, yuzu_gw_guardian_signal:reserved(S6)),
    true = yuzu_gw_guardian_store:delete_owed(owed(agent(5))),
    ?assertEqual(0, yuzu_gw_guardian_signal:reserved(tick(201 * ?SEC, ?OPEN, S6))),
    _ = signals().

%%%===================================================================
%%% replay: answered, silent
%%%===================================================================

a_frame_after_the_replay_answers_it() ->
    _ = session(agent(1)),
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), 0),
    %% a frame already admitted (and in flight) when the replay is sent
    {ok, Old} = yuzu_gw_guardian_store:admit(agent(1), #{payload => <<1>>}, 0),
    S1 = tick(?SEC, ?OPEN, yuzu_gw_guardian_signal:new()),
    ?assertEqual([{agent(1), replay, false}], signals()),
    %% its wake-up is handled after the replay: not an answer
    S2 = yuzu_gw_guardian_signal:note_frame(agent(1), Old, 1500, S1),
    S3 = tick(36 * ?SEC, ?OPEN, S2),
    %% so the agent is silent: asked again
    ?assertEqual([{agent(1), replay, true}], signals()),
    ?assertEqual(asked, state_of(agent(1))),
    %% a frame admitted after the second replay answers it
    {ok, New} = yuzu_gw_guardian_store:admit(agent(1), #{payload => <<2>>}, 36000),
    S4 = yuzu_gw_guardian_signal:note_frame(agent(1), New, 40000, S3),
    S5 = tick(80 * ?SEC, ?OPEN, S4),
    ?assertEqual([], signals()),
    ?assertEqual(0, yuzu_gw_guardian_signal:reserved(S5)),
    %% the row stays, replayed and quiet (the backoff memory), and is not counted as owed
    ?assertEqual(asked, state_of(agent(1))),
    ?assertEqual(0, yuzu_gw_guardian_store:owed_count()),
    _ = tick(500 * ?SEC, ?OPEN, S5),
    ?assertEqual([], signals()),
    ?assertEqual(0, unanswered()).

silence_retries_then_ends_the_row() ->
    _ = session(agent(1)),
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), 0),
    S1 = tick(?SEC, ?OPEN, yuzu_gw_guardian_signal:new()),
    ?assertEqual([{agent(1), replay, false}], signals()),
    %% one ms short of 35 s: still waiting
    S1b = tick(?SEC + 34999, ?OPEN, S1),
    ?assertEqual([], signals()),
    ?assertEqual(asked, state_of(agent(1))),
    %% 35 s: back to owed with no backoff, and asked again in the same tick
    S2 = tick(?SEC + 35000, ?OPEN, S1b),
    ?assertEqual([{agent(1), replay, true}], signals()),
    ?assertMatch(#{state := asked, rounds := 0, not_before_ms := 0}, owed(agent(1))),
    ?assertEqual(0, unanswered()),
    %% the second silence
    S3 = tick(?SEC + 70000, ?OPEN, S2),
    ?assertEqual([{agent(1), replay, true}], signals()),
    ?assertEqual(0, unanswered()),
    %% the third ends the row: counted, not asked again
    S4 = tick(?SEC + 105000, ?OPEN, S3),
    ?assertEqual([], signals()),
    ?assertEqual(none, owed(agent(1))),
    ?assertEqual(1, unanswered()),
    ?assertEqual(0, yuzu_gw_guardian_signal:reserved(S4)),
    _ = tick(?SEC + 400000, ?OPEN, S4),
    ?assertEqual([], signals()),
    ?assertEqual(1, unanswered()).

an_answer_resets_the_silent_count() ->
    _ = session(agent(1)),
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), 0),
    S1 = tick(?SEC, ?OPEN, yuzu_gw_guardian_signal:new()),
    S2 = tick(?SEC + 35000, ?OPEN, S1),
    S3 = tick(?SEC + 70000, ?OPEN, S2),
    ?assertEqual([{agent(1), replay, false}, {agent(1), replay, true}, {agent(1), replay, true}],
                 signals()),
    %% the third replay is answered
    {ok, Seq} = yuzu_gw_guardian_store:admit(agent(1), #{payload => <<3>>}, 0),
    S4 = yuzu_gw_guardian_signal:note_frame(agent(1), Seq, ?SEC + 72000, S3),
    S5 = tick(?SEC + 140000, ?OPEN, S4),
    ?assertEqual([], signals()),
    ?assertEqual(0, unanswered()),
    %% given up again much later (a new episode), then silent: the count starts from zero,
    %% so it takes three silent replays again
    T1 = ?SEC + 2000001,
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), T1),
    S6 = tick(T1, ?OPEN, S5),
    S7 = tick(T1 + 35000, ?OPEN, S6),
    S8 = tick(T1 + 70000, ?OPEN, S7),
    ?assertEqual(0, unanswered()),
    _ = tick(T1 + 105000, ?OPEN, S8),
    ?assertEqual(1, unanswered()),
    _ = signals().

%% Row 15 (UP-15): a signal that finds no session is not a verdict on the row. The row stays
%% (the session may be inside an owner restart, 22 s at worst), nothing is reserved, nothing
%% is sent, and after 120 s of unbroken absence the tick deletes the row it read and counts
%% that. The clock starts at the first tick that finds the session missing.
an_absent_session_keeps_the_row_for_120_s() ->
    ok = yuzu_gw_guardian_store:mark_owed(agent(9), 0),
    S1 = lists:foldl(fun(T, S) -> tick(T * ?SEC, ?OPEN, S) end,
                     yuzu_gw_guardian_signal:new(), lists:seq(1, 120)),
    ?assertMatch(#{state := owed, gen := 1}, owed(agent(9))),
    ?assertEqual(0, yuzu_gw_guardian_signal:reserved(S1)),
    ?assertEqual([], signals()),
    ?assertEqual(0, dropped(absent)),
    %% 120 s after the first tick that missed it (the one at 1 s): gone, once, counted
    S2 = tick(121 * ?SEC, ?OPEN, S1),
    ?assertEqual(none, owed(agent(9))),
    ?assertEqual(1, dropped(absent)),
    _ = tick(122 * ?SEC, ?OPEN, S2),
    ?assertEqual(1, dropped(absent)),
    %% the closed gate holds only: the same rule
    ok = yuzu_gw_guardian_store:mark_owed(agent(8), 200 * ?SEC),
    S3 = lists:foldl(fun(T, S) -> tick(T * ?SEC, closed, S) end,
                     yuzu_gw_guardian_signal:new(), lists:seq(201, 320)),
    ?assertMatch(#{state := owed}, owed(agent(8))),
    _ = tick(321 * ?SEC, closed, S3),
    ?assertEqual(none, owed(agent(8))),
    ?assertEqual(2, dropped(absent)).

the_absence_clock_restarts_when_the_session_returns() ->
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), 0),
    S1 = lists:foldl(fun(T, S) -> tick(T * ?SEC, closed, S) end,
                     yuzu_gw_guardian_signal:new(), lists:seq(1, 100)),
    ?assertMatch(#{state := owed}, owed(agent(1))),
    %% the session is back for one tick: a hold goes
    Spy = session(agent(1)),
    S2 = tick(101 * ?SEC, closed, S1),
    ?assertEqual([{agent(1), hold, false}], signals()),
    ok = yuzu_gw_registry:deregister_agent(agent(1)),
    Spy ! stop,
    %% gone again: 120 s from the first miss AFTER the return, not from the first one. The
    %% tick looks for a session only when a signal is due (the hold of 60 s after the one
    %% just sent, at 161 s), so that is where the new absence starts.
    S3 = lists:foldl(fun(T, S) -> tick(T * ?SEC, closed, S) end, S2, lists:seq(102, 280)),
    ?assertMatch(#{state := owed}, owed(agent(1))),
    _ = tick(281 * ?SEC, closed, S3),
    ?assertEqual(none, owed(agent(1))),
    ?assertEqual(1, dropped(absent)).

%% The reaper decides on the row it read; a give-up that marked the agent again since is a
%% new episode, which an old absence does not own.
the_reaper_deletes_only_the_row_it_read() ->
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), 0),
    S1 = lists:foldl(fun(T, S) -> tick(T * ?SEC, closed, S) end,
                     yuzu_gw_guardian_signal:new(), lists:seq(1, 120)),
    Fired = with_remark_hook(lookup, agent(1), 121 * ?SEC,
                             fun() -> tick(121 * ?SEC, closed, S1) end),
    ?assertEqual(1, Fired),
    ?assertMatch(#{state := owed, gen := 2}, owed(agent(1))),
    ?assertEqual(0, dropped(absent)).

%% Plan v3 2.1: the cast names the session the row belongs to, so a session that is not that
%% one can refuse it. A row made without a session (a test, or an entry admitted without one)
%% carries `undefined', which no session refuses.
a_signal_carries_the_rows_session() ->
    _ = session(agent(1)),
    _ = session(agent(2)),
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), #{session => <<"s-sig-agent-1">>,
                                                      peer => <<"10.0.0.1">>, from => upstream}, 0),
    ok = yuzu_gw_guardian_store:mark_owed(agent(2), 0),
    _ = tick(?SEC, closed, yuzu_gw_guardian_signal:new()),
    ?assertEqual([{agent(1), <<"s-sig-agent-1">>}, {agent(2), undefined}],
                 lists:sort(row_sessions())).

restart_adopts_replayed_rows() ->
    _ = session(agent(1)),
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), 0),
    {ok, _} = yuzu_gw_guardian_store:set_replayed(agent(1), 1000),
    %% a new process knows nothing of that replay; the first tick adopts it at the row's stamp
    S1 = tick(2000, ?OPEN, yuzu_gw_guardian_signal:new()),
    ?assertEqual([], signals()),
    ?assertEqual(asked, state_of(agent(1))),
    S2 = tick(1000 + 35000, ?OPEN, S1),
    ?assertEqual([{agent(1), replay, true}], signals()),
    %% adopted rows hold no reservation (only the replay the process itself sent does)
    S3 = tick(1000 + 70000, ?OPEN, S2),
    ?assertEqual([{agent(1), replay, true}], signals()),
    _ = S3.

the_owed_count_falls() ->
    Agents = [agent(I) || I <- lists:seq(1, 4)],
    [session(A) || A <- Agents],
    [ok = yuzu_gw_guardian_store:mark_owed(A, 0) || A <- Agents],
    ?assertEqual(4, yuzu_gw_guardian_store:owed_count()),
    %% a replay takes agents 1 to 4 out of the count
    S1 = tick(?SEC, (open())#{max => 2 * 384 * 2 + 1}, yuzu_gw_guardian_signal:new()),
    ?assertEqual(2, length([x || {_, replay, _} <- signals()])),
    ?assertEqual(2, yuzu_gw_guardian_store:owed_count()),
    %% the end of a session takes one (what yuzu_gw_agent does)
    true = yuzu_gw_guardian_store:delete_owed(owed(lists:last(Agents))),
    ?assertEqual(1, yuzu_gw_guardian_store:owed_count()),
    %% silence puts a replayed one back (the count rises), the third silence takes it out
    S2 = tick(?SEC + 35000, closed, S1),
    ?assertEqual(3, yuzu_gw_guardian_store:owed_count()),
    _ = signals(),
    %% a replayed row nothing has touched for 30 minutes is swept, and was never in the count
    {ok, _} = yuzu_gw_guardian_store:set_replayed(agent(1), 5000),
    ?assertEqual(2, yuzu_gw_guardian_store:owed_count()),
    ?assertEqual(1, yuzu_gw_guardian_store:sweep_owed(5000 + 1800000)),
    ?assertEqual(2, yuzu_gw_guardian_store:owed_count()),
    _ = S2.

note_frame_is_free_for_other_agents() ->
    S = yuzu_gw_guardian_signal:new(),
    ?assert(S =:= yuzu_gw_guardian_signal:note_frame(agent(1), 1, S)),
    ?assertEqual(0, yuzu_gw_guardian_signal:reserved(S)).

%%%===================================================================
%%% S2 at reduced scale (plan v2 section 5)
%%%===================================================================

%% Many agents owed at once, the server back: every one replays and sends its frames,
%% the hold never passes half of its bounds counting the reservations, no frame is
%% refused (no queue_full, no bytes_full), and the owed count reaches 0. The frames are
%% real admissions to the real table; the drain is a deletion two ticks after admission.
s2_many_agents_replay_under_the_mark() ->
    N = 600,
    FramesPer = 20,
    application:set_env(yuzu_gw, guardian_hold_max_bytes, 8388608),
    yuzu_gw_guardian_store:delete_table(),
    ok = yuzu_gw_guardian_store:ensure_table(),
    Agents = [agent(I) || I <- lists:seq(1, N)],
    [session(A) || A <- Agents],
    [ok = yuzu_gw_guardian_store:mark_owed(A, I) || {I, A} <- lists:zip(lists:seq(1, N), Agents)],
    #{max := Max, max_bytes := MaxBytes} = yuzu_gw_guardian_store:limits(),
    Frame = #{plugin => <<"__guard__">>, payload => binary:copy(<<7>>, 4096)},
    World = #{max => Max, max_bytes => MaxBytes, frame => Frame, frames_per => FramesPer},
    #{ticks := Ticks, entries := EntriesLoad, bytes := BytesLoad, refused := Refused,
      most := Most} = s2_loop(World, 1000 * ?SEC, 0, yuzu_gw_guardian_signal:new(), [],
                              #{entries => 0, bytes => 0, refused => 0, most => 0}),
    ?debugFmt("S2 at ~b agents (budget ~b MiB): owed = 0 after ~b ticks (~b s synthetic), "
              "at most ~b agents replaying at once; the hold plus reservations took at most "
              "~b% of the entry mark and ~b% of the byte mark; ~b frames refused",
              [N, MaxBytes div 1048576, Ticks, Ticks, Most, EntriesLoad, BytesLoad, Refused]),
    ?assertEqual(0, Refused),
    ?assertEqual(0, yuzu_gw_guardian_store:owed_count()),
    ?assert(EntriesLoad =< 100),
    ?assert(BytesLoad =< 100),
    ?assert(Most >= 1),
    %% every agent was replayed, none was asked again (each answered)
    ?assertEqual(N, length([A || A <- Agents, state_of(A) =:= asked])),
    ?assertEqual(0, unanswered()).

%% One tick per synthetic second. Pending: {the tick the frame is delivered at, Seq}.
s2_loop(_World, _Now, Tick, _Sig, _Pending, _Acc) when Tick >= 3000 ->
    erlang:error({s2_did_not_finish, Tick});
s2_loop(#{max := Max, max_bytes := MaxBytes, frame := Frame, frames_per := FramesPer} = World,
        Now, Tick, Sig, Pending, Acc) ->
    #{count := Held, bytes := Bytes} = yuzu_gw_guardian_store:counts(),
    Gate = #{held => Held, bytes => Bytes, max => Max, max_bytes => MaxBytes},
    Before = length(yuzu_gw_guardian_store:replayed_rows()),
    Sig1 = tick(Now, Gate, Sig),
    Reserved = yuzu_gw_guardian_signal:reserved(Sig1),
    %% the replays of this tick (the rows that went to replayed), each from its spy
    NewReplays = length(yuzu_gw_guardian_store:replayed_rows()) - Before,
    Replayed = await_replays(NewReplays),
    ?assertEqual(NewReplays, length(Replayed)),
    {Sig2, New, Bad} =
        lists:foldl(
          fun(A, Outer) ->
              lists:foldl(
                fun(_, {S, Fs, B}) ->
                    case yuzu_gw_guardian_store:admit(A, Frame, Now) of
                        {ok, Seq} -> {yuzu_gw_guardian_signal:note_frame(A, Seq, Now, S),
                                      [{Tick + 2, Seq} | Fs], B};
                        {error, _} -> {S, Fs, B + 1}
                    end
                end, Outer, lists:seq(1, FramesPer))
          end, {Sig1, [], 0}, Replayed),
    #{count := Held2, bytes := Bytes2} = yuzu_gw_guardian_store:counts(),
    E = yuzu_gw_guardian_signal:reserve_entries(),
    B = yuzu_gw_guardian_signal:reserve_bytes(),
    %% the load the gate protects: on a tick that sends replays, what was held when it
    %% decided plus a full tail for every agent holding a reservation after it (the
    %% invariant the gate states: later the agents' own frames are counted in the hold
    %% as well as in their reservations, so the sum is not the invariant on other ticks),
    %% and on every tick what is really held once the replayed agents' frames are in
    AtGate = fun(Now0, Per, Half) when NewReplays > 0 -> (Now0 + Reserved * Per) * 100 div Half;
                (_, _, _) -> 0
             end,
    EntriesLoad = max(AtGate(Held, E, Max div 2), Held2 * 100 div (Max div 2)),
    BytesLoad = max(AtGate(Bytes, B, MaxBytes div 2), Bytes2 * 100 div (MaxBytes div 2)),
    {Gone, Stay} = lists:partition(fun({At, _}) -> At =< Tick end, Pending),
    [ok = yuzu_gw_guardian_store:delete(Seq) || {_, Seq} <- Gone],
    Acc1 = Acc#{entries := max(maps:get(entries, Acc), EntriesLoad),
                bytes := max(maps:get(bytes, Acc), BytesLoad),
                refused := maps:get(refused, Acc) + Bad,
                most := max(maps:get(most, Acc), Reserved)},
    case yuzu_gw_guardian_store:owed_count() =:= 0 andalso New =:= [] andalso Stay =:= [] of
        true  -> Acc1#{ticks => Tick};
        false -> s2_loop(World, Now + ?SEC, Tick + 1, Sig2, New ++ Stay, Acc1)
    end.

%% Wait for the N replay casts of a tick (holds go to the same spies and are skipped).
await_replays(0) -> [];
await_replays(N) ->
    receive
        {sig, A, replay, _} -> [A | await_replays(N - 1)];
        {sig, _, hold, _}   -> await_replays(N);
        {sig_detail, _, _, _, _} -> await_replays(N)
    after 5000 -> erlang:error({replays_missing, N})
    end.

%%%===================================================================
%%% The gateway sends nothing but these two commands (plan 3.11)
%%%===================================================================

command_has_two_clauses_and_no_third_test() ->
    ?assertMatch(#{plugin := <<"__guard__">>, action := <<"hold">>},
                 yuzu_gw_guardian_signal:command(hold)),
    ?assertMatch(#{plugin := <<"__guard__">>, action := <<"replay">>},
                 yuzu_gw_guardian_signal:command(replay)),
    [?assertError(function_clause, yuzu_gw_guardian_signal:command(Other))
     || Other <- [push_rules, get_status, <<"hold">>, <<"push_rules">>, "hold", undefined, #{}]],
    ?assertEqual([hold, replay], yuzu_gw_guardian_signal:signals()),
    ?assertNot(yuzu_gw_guardian_signal:is_signal_reply(<<>>)),
    ?assertNot(yuzu_gw_guardian_signal:is_signal_reply(<<"cmd-1">>)),
    ?assertNot(yuzu_gw_guardian_signal:is_signal_reply(undefined)),
    ?assert(yuzu_gw_guardian_signal:is_signal_reply(<<"gwg-abc">>)).

%% A source-text pin: the two action names and the minted id prefix are written in ONE
%% module, and the only caller of the session-side send is the signal tick, so no other
%% module can mint a gateway command or send one to an agent about a Guardian signal.
only_the_signal_module_builds_or_sends_signals_test() ->
    Src = filename:join(code:lib_dir(yuzu_gw), "src"),
    {ok, Files} = file:list_dir(Src),
    Erl = [F || F <- Files, filename:extension(F) =:= ".erl"],
    ?assert(length(Erl) > 20),
    Has = fun(F, Needle) ->
              {ok, Bin} = file:read_file(filename:join(Src, F)),
              binary:match(Bin, Needle) =/= nomatch
          end,
    Allowed = fun(Names) -> lists:sort(Names) end,
    ?assertEqual(Allowed(["yuzu_gw_guardian_signal.erl"]),
                 Allowed([F || F <- Erl, Has(F, <<"<<\"gwg-\"">>)])),
    ?assertEqual(Allowed(["yuzu_gw_guardian_signal.erl"]),
                 Allowed([F || F <- Erl, Has(F, <<"<<\"replay\">>">>)])),
    %% the tick is called from the upstream process only
    ?assertEqual(["yuzu_gw_upstream.erl"],
                 [F || F <- Erl, Has(F, <<"yuzu_gw_guardian_signal:tick(">>)]),
    ?assertEqual(["yuzu_gw_guardian_signal.erl"],
                 [F || F <- Erl, Has(F, <<"yuzu_gw_agent:guardian_signal(">>)]).

%%%===================================================================
%%% CH-15 and sre-8: a decision of the tick never deletes a mark made after it read
%%% (plan v3 section 2.2, 10 row 1)
%%%===================================================================

%% Run Fun with the registry lookup of Agent made to fire ONE re-mark of that agent right
%% after the call that precedes the tick's delete, and the hook's count returned.
%% `owed/1' fires on its first call after Arm (the read of a decision), `lookup' fires on
%% the first registry lookup of the agent (a signal that finds no session).
with_remark_hook(Where, Agent, MarkAt, Fun) ->
    Fired = atomics:new(1, []),
    Fire = fun() ->
               case atomics:compare_exchange(Fired, 1, 0, 1) of
                   ok -> ok = yuzu_gw_guardian_store:mark_owed(Agent, MarkAt);
                   _  -> ok
               end
           end,
    %% the live session the lookups after the first one find
    Spy = spawn(?MODULE, spy, [self(), Agent]),
    Mod = case Where of
              owed ->
                  ok = meck:new(yuzu_gw_guardian_store, [passthrough, no_link]),
                  ok = meck:expect(yuzu_gw_guardian_store, owed,
                                   fun(A) when A =:= Agent ->
                                           R = meck:passthrough([A]), Fire(), R;
                                      (A) -> meck:passthrough([A])
                                   end),
                  yuzu_gw_guardian_store;
              lookup ->
                  %% the first lookup of the agent finds no session (and the re-mark lands);
                  %% the ones after it find a live one, so only the decision under test is a miss
                  ok = meck:new(yuzu_gw_registry, [passthrough, no_link]),
                  ok = meck:expect(yuzu_gw_registry, lookup_local_session,
                                   fun(A) when A =:= Agent ->
                                           case atomics:get(Fired, 1) of
                                               0 -> Fire(), error;
                                               _ -> {ok, {Spy, <<"s-hook">>}}
                                           end;
                                      (A) -> meck:passthrough([A])
                                   end),
                  yuzu_gw_registry
          end,
    try Fun(), atomics:get(Fired, 1)
    after meck:unload(Mod), Spy ! stop
    end.

ch15_silent_end_keeps_a_re_marked_row() ->
    _ = session(agent(1)),
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), 0),
    S1 = tick(?SEC, ?OPEN, yuzu_gw_guardian_signal:new()),
    S2 = tick(?SEC + 35000, ?OPEN, S1),
    S3 = tick(?SEC + 70000, ?OPEN, S2),
    _ = signals(),
    %% the third silent tick reads the row, and a give-up re-marks it before the tick
    %% decides: the row is a new episode now and must outlive the decision
    Fired = with_remark_hook(owed, agent(1), ?SEC + 105000,
                             fun() -> tick(?SEC + 105000, ?OPEN, S3) end),
    ?assertEqual(1, Fired),
    ?assertMatch(#{state := owed, rounds := 1}, owed(agent(1))),
    ?assertEqual(0, unanswered()),
    _ = signals().

ch15_replay_no_session_keeps_a_re_marked_row() ->
    %% no session is registered for the agent: its signal finds none
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), 0),
    Fired = with_remark_hook(lookup, agent(1), 500,
                             fun() -> tick(?SEC, ?OPEN, yuzu_gw_guardian_signal:new()) end),
    ?assertEqual(1, Fired),
    %% the replay found no session before it moved the row, so the re-mark only raised the
    %% generation; the hold that follows finds the session and goes
    ?assertMatch(#{state := owed, rounds := 0, gen := 2}, owed(agent(1))),
    ?assertEqual([{agent(1), hold, false}], signals()).

ch15_hold_no_session_keeps_a_re_marked_row() ->
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), 0),
    Fired = with_remark_hook(lookup, agent(1), 500,
                             fun() -> tick(?SEC, closed, yuzu_gw_guardian_signal:new()) end),
    ?assertEqual(1, Fired),
    ?assertMatch(#{state := owed}, owed(agent(1))),
    ?assertMatch(#{gen := 2}, owed(agent(1))),
    ?assertEqual([], signals()).

%% The owed count was a bare atomic the tick trusted: a kill between a row write and its
%% count left it short for the life of the node, and the tick then skipped every signal.
%% Whatever a count cache says, the rows decide.
a_lone_owed_agent_is_signalled_when_the_cache_reads_zero() ->
    _ = session(agent(1)),
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), 0),
    [{meta, Atomics, _, _, _, _}] = ets:lookup(yuzu_gw_guardian_hold, meta),
    %% the fourth slot was the owed counter; a table without it has nothing to poke
    try atomics:put(Atomics, 4, 0) catch error:badarg -> ok end,
    _ = tick(?SEC, closed, yuzu_gw_guardian_signal:new()),
    ?assertEqual([{agent(1), hold, false}], signals()).

%%%===================================================================
%%% The hold cadence (plan v3 section 2.2 rows 1, 2, 4; section 10 row 3)
%%%===================================================================

%% CH-14 (ret-5). The first hold of a row used to wait for the tick's fan-out, which on a map
%% in key order sent renewals before first holds: at 60,000 owed agents the last first hold
%% went out 359 s after the mark. Now whoever makes the row sends its hold in that call, so no
%% first hold waits behind a renewal at any fleet size, and a renewal goes to no agent that
%% has answered. 1,100 agents, so that the 500 a tick limit shows.
ch14_the_marker_sends_the_first_hold() ->
    N = 1100,
    Agents = [agent(I) || I <- lists:seq(1, N)],
    [session(A) || A <- Agents],
    T0 = erlang:monotonic_time(millisecond),
    [ok = yuzu_gw_guardian:give_up(A, ttl, 1, #{session => <<"s-", A/binary>>, peer => <<"p">>,
                                                 from => upstream}) || A <- Agents],
    First = receive_n_details(N),
    %% one hold each, to the agent's own session, resent false, and the row names its id
    ?assertEqual(lists:sort(Agents), lists:sort([A || {A, _, _, _} <- First])),
    ?assertEqual([{hold, <<"s-", A/binary>>} || A <- lists:sort(Agents)],
                 [{S, RS} || {_, S, _, RS} <- lists:sort(First)]),
    [?assertMatch(#{hold_id := Id, hold_ms := Ms, hold_acked := false} when Id =:= FirstId andalso is_integer(Ms),
                  owed(A)) || {A, hold, FirstId, _} <- First],
    %% nothing before 60 s
    S0 = yuzu_gw_guardian_signal:new(),
    S1 = lists:foldl(fun(T, S) -> tick(T0 + T * ?SEC, closed, S) end, S0, lists:seq(1, 59)),
    ?assertEqual([], details()),
    %% half of them answer; the renewal goes to the others only, 500 in a tick
    Acked = [A || {A, _, Id, _} <- First, lists:member(A, [agent(I) || I <- lists:seq(1, N, 2)]),
                  {ok, _} <- [yuzu_gw_guardian_store:ack_hold(A, Id)]],
    ?assertEqual(N div 2, length(Acked)),
    S2 = tick(T0 + 61 * ?SEC, closed, S1),
    R1 = receive_n_details(500),
    ?assertEqual([], details()),
    S3 = tick(T0 + 62 * ?SEC, closed, S2),
    R2 = receive_n_details(50),
    _ = tick(T0 + 63 * ?SEC, closed, S3),
    ?assertEqual([], details()),
    Renewals = R1 ++ R2,
    ?assertEqual(lists:sort(Agents -- Acked), lists:sort([A || {A, _, _, _} <- Renewals])),
    [begin
         FirstId = hd([I || {Ag, _, I, _} <- First, Ag =:= A]),
         ?assertNotEqual(FirstId, Id),
         ?assertMatch(#{hold_id := Id, hold_acked := false}, owed(A))
     end || {A, hold, Id, _} <- Renewals],
    %% there is no cap on how often: the first 500 are due again 60 s after their renewal
    _ = tick(T0 + 121 * ?SEC, closed, S3),
    R3 = receive_n_details(500),
    ?assertEqual(lists:sort([A || {A, _, _, _} <- R1]), lists:sort([A || {A, _, _, _} <- R3])).

receive_n_details(0) -> [];
receive_n_details(N) ->
    receive
        {sig_detail, A, S, Id, RS} -> [{A, S, Id, RS} | receive_n_details(N - 1)];
        {sig, _, _, _} -> receive_n_details(N)
    after 10000 -> erlang:error({details_missing, N})
    end.

%% CH-19 variant B (UP-19), fix-agnostic: the channel loses the first five signals, whatever
%% their times. A cap of five sends, as the first build had, never sends a sixth, the agent
%% stays unfrozen and trims the report. Now the hold goes on every 60 s, the sixth is
%% delivered, the agent answers it, and the sending stops.
ch19_b_the_hold_goes_on_until_the_agent_answers() ->
    Spy = session(agent(1), 5),
    T0 = erlang:monotonic_time(millisecond),
    ok = yuzu_gw_guardian:give_up(agent(1), ttl, 1, #{session => <<"s-sig-agent-1">>,
                                                       peer => <<"p">>, from => upstream}),
    %% the tick runs every second for eight minutes of virtual time, the model agent answering
    %% the first hold that reaches it
    {_, Times, Answered} =
        lists:foldl(fun(T, {S, Seen, Ans}) ->
                            S1 = tick(T0 + T * ?SEC, closed, S),
                            Now = casts(Spy),
                            Seen1 = Seen ++ [T || Now > length(Seen)],
                            Ans1 = case {Ans, details()} of
                                       {false, [{_, hold, Id, _} | _]} ->
                                           {ok, _} = yuzu_gw_guardian_store:ack_hold(agent(1), Id),
                                           T;
                                       {_, _} ->
                                           Ans
                                   end,
                            {S1, Seen1, Ans1}
                    end, {yuzu_gw_guardian_signal:new(), [0], false}, lists:seq(1, 480)),
    %% the marker's hold at 0 s, then every 60 s; the sixth, at 300 s, is the first delivered
    ?assertEqual([0, 60, 120, 180, 240, 300], Times),
    ?assertEqual(300, Answered),
    ?assertMatch(#{hold_acked := true}, owed(agent(1))),
    %% the margin the owner asked to see: the sixth hold reaches the agent 300 s after the
    %% mark, against the 300 s between the hold TTL and the agent's trim age
    ?debugFmt("CH-19 B: first delivered hold at ~b s after the mark", [Answered]).

%% The row names the current hold, so a reply names a row and not a guess: each send has a
%% new id; an acknowledgement of an older id, of a foreign id, or of a row that is not `owed'
%% changes nothing; the right one does, once.
the_row_names_the_current_hold() ->
    _ = session(agent(1)),
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), 0),
    S1 = tick(?SEC, closed, yuzu_gw_guardian_signal:new()),
    [{_, hold, Id1, _}] = details(),
    ?assertMatch(#{hold_id := Id1, hold_ms := ?SEC}, owed(agent(1))),
    _ = tick(61 * ?SEC, closed, S1),
    [{_, hold, Id2, _}] = details(),
    ?assertNotEqual(Id1, Id2),
    ?assertMatch(#{hold_id := Id2, hold_ms := 61000}, owed(agent(1))),
    %% the reply to the first hold arrives late: the row's current hold is the second
    ?assertEqual(skip, yuzu_gw_guardian_store:ack_hold(agent(1), Id1)),
    ?assertEqual(skip, yuzu_gw_guardian_store:ack_hold(agent(1), <<"gwg-not-ours">>)),
    ?assertEqual(gone, yuzu_gw_guardian_store:ack_hold(agent(2), Id2)),
    ?assertMatch(#{hold_acked := false}, owed(agent(1))),
    ?assertMatch({ok, #{hold_acked := true}}, yuzu_gw_guardian_store:ack_hold(agent(1), Id2)),
    %% once: a second is no change
    ?assertEqual(skip, yuzu_gw_guardian_store:ack_hold(agent(1), Id2)),
    %% an `asked' row ignores it, and the round's end re-arms the hold
    ok = yuzu_gw_guardian_store:mark_owed(agent(3), 0),
    #{hold_id := undefined} = owed(agent(3)),
    {ok, #{hold_acked := false}} = yuzu_gw_guardian_store:set_replayed(agent(1), 70 * ?SEC),
    ?assertEqual(skip, yuzu_gw_guardian_store:ack_hold(agent(1), Id2)).
