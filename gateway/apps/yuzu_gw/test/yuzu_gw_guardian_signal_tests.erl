%%%-------------------------------------------------------------------
%%% @doc EUnit tests for the hold and replay signals the gateway sends its agents
%%% (#10803): the tick of yuzu_gw_guardian_signal driven with a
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
       {timeout, 120, fun hold_once_then_every_minute_five_at_most/0}},
      {"CH-14: the first hold of every row is sent by the call that made it, and an acknowledged row is never renewed",
       {timeout, 120, fun ch14_the_marker_sends_the_first_hold/0}},
      {"CH-19 variant B: the first five holds are lost, a sixth and a seventh follow within 60 s each, and holds stop after held",
       {timeout, 120, fun ch19_b_the_hold_goes_on_until_the_agent_answers/0}},
      {"a hold carries a new id each time, the row names the current one, and a stale or foreign acknowledgement changes nothing",
       fun the_row_names_the_current_hold/0},
      {"FLIPPED (#10803): hold: none for a give-up that is not owed (too_large, rejected, unavailable); poison is returned and owed, so it is held like ttl",
       fun no_hold_for_a_definite_fault/0},
      {"hold: none once the agent is sent its replay, and a hold goes to the agent that is still waiting",
       fun hold_goes_to_the_agents_that_wait/0},
      {"replay: only when the gate is open, and the row becomes asked",
       fun replay_only_when_the_gate_opens/0},
      {"#10803: a gate that is shut only by a shared failure lets one probe replay through, at most one in 30 s, to the agent owed longest",
       fun a_probe_gate_lets_one_replay_through_per_30_s/0},
      {"replay: waits for NotBeforeMs (a round that ended unclean is held back by its backoff)",
       fun replay_honours_not_before/0},
      {"replay: paced, at most 200 new agents a tick, oldest first",
       fun replay_is_paced_oldest_first/0},
      {"replay room: node level counts the asked rows as the reservation; held plus (asked + 1) tails never passes half the entry cap or half the byte budget",
       fun reservation_bounds_the_replays/0},
      {"replay room: agent level, an agent whose own frames are draining waits a tick and the next agent in line is asked",
       fun an_agent_still_draining_waits/0},
      {"UP-22: the reservation is the asked rows: it survives a restart of the tick state and ends with done, busy, a timeout, no_custody or the row",
       fun the_reservation_is_the_asked_rows/0},
      {"FLIPPED (UP-17): a frame of the agent after the replay does not answer it; the round stays asked and only lengthens its timeout, to 180 s at most",
       fun a_frame_after_the_replay_answers_it/0},
      {"FLIPPED CH-17 (UP-16): a replay with no answer in 60 s goes back to owed with a hold and is never deleted, however many times",
       {timeout, 120, fun silence_retries_then_ends_the_row/0}},
      {"CH-17: with the server back after a long outage an unanswered agent is asked again within 5 minutes",
       {timeout, 120, fun an_unanswered_agent_is_asked_within_five_minutes/0}},
      {"an answer (done) ends a round and resets the unanswered count",
       fun an_answer_resets_the_silent_count/0},
      {"#10803: an agent with no session keeps its row and reserves nothing; the row goes after 600 s of unbroken absence, counted",
       fun an_absent_session_keeps_the_row_for_600_s/0},
      {"#11101: a row that still owes a replay outlasts the agent's longest reconnect wait",
       fun the_owed_absence_limit_outlasts_the_agents_reconnect_wait/0},
      {"#10803: the absence clock restarts when the session comes back",
       fun the_absence_clock_restarts_when_the_session_returns/0},
      {"R2 (erl2-1, sec2-2): 250 acknowledged rows of absent agents, all older than a live agent's, do not hold its replay or its hold, and are reaped after 600 s of absence",
       {timeout, 120, fun absent_acked_rows_do_not_take_the_window/0}},
      {"R2 (perf2-2): 1,200 sessionless unacknowledged rows, all older than a live agent's, do not delay its hold or its replay",
       {timeout, 120, fun sessionless_rows_do_not_take_the_window/0}},
      {"R2: rows of agents that cannot get room (their peer is full) do not take the replay window from an agent that can",
       fun rows_without_room_do_not_take_the_replay_window/0},
      {"R2 (sec2-2): a no_custody row and an acknowledged owed row of an agent with NO session are reaped after the first tick that missed it (no_custody at 120 s, owed at 600 s), from the same clock; of a LIVE session they are never deleted, however long it is silent",
       {timeout, 120, fun the_reaper_covers_acked_and_no_custody_rows_of_absent_agents/0}},
      {"R2: the absence clock of an acknowledged row restarts when the session returns, and a registry that is unavailable starts no clock and clears the one running",
       {timeout, 120, fun the_reaper_clock_restarts_and_ignores_an_unavailable_registry/0}},
      {"#10803: the reaper deletes only the row it read",
       fun the_reaper_deletes_only_the_row_it_read/0},
      {"#10803: every signal carries the session id of the row",
       fun a_signal_carries_the_rows_session/0},
      {"FLIPPED CH-18 (UP-23): a restarted tick adopts nothing and forgets nothing: asked rows time out from their own AskMs, settled rows are asked by nobody",
       fun restart_adopts_replayed_rows/0},
      {"the owed gauge counts owed and asked rows; a settled row, a deleted row and no_custody take a row out of it",
       fun the_owed_count_falls/0},
      {"a failed agent (no_custody) is sent no hold and no replay for the rest of the session",
       fun no_custody_is_sent_nothing/0},
      {"S2 (reduced): hundreds of owed agents replay through the reservation without the hold ever passing the mark",
       {timeout, 120, fun s2_many_agents_replay_under_the_mark/0}},
      {"CH-20 (#10803): at the lowest per-agent cap (one tail) a whole replay round is admitted and settles; the backoff of the rounds before it did not shrink",
       fun ch20_a_whole_round_completes_at_the_lowest_cap/0},
      {"CH-22 (#10803): the peer's held frames take room too, and the off switch skips the check",
       fun a_replay_needs_room_for_the_peers_held_frames/0},
      {"CH-22 (#10803): a replay goes only while the agent's peer has room, in half of its share, for another tail on top of its held frames and the tails of its asked rows",
       fun a_replay_needs_room_in_the_peers_share/0},
      {"CH-22 (#10803): at one address no more replays are asked than the hold takes marked frames for",
       fun a_replay_to_one_address_asks_no_more_than_the_hold_takes/0},
      {"CH-22 (#10803): the byte half of the address share bounds the replays at one address",
       fun a_replay_to_one_address_is_bound_by_half_the_bytes/0},
      {"COD-R3-04: an older frame time (a frame a repair found later) never moves an agent's replay activity back",
       fun an_older_frame_never_moves_the_stamp_back/0},
      {"a frame of an agent with no replay in the air changes nothing",
       fun note_frame_is_free_for_other_agents/0},
      {"CH-15 (i): a row re-marked after the timeout pass read it keeps its round, and the timeout is not applied",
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
    [application:unset_env(yuzu_gw, K) || K <- [guardian_hold_max, guardian_hold_max_bytes, guardian_hold_max_per_agent, guardian_hold_peer_divisor]],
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
    [application:unset_env(yuzu_gw, K) || K <- [guardian_hold_max, guardian_hold_max_bytes, guardian_hold_max_per_agent, guardian_hold_peer_divisor]],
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

%% The registry's deregistration is a cast: wait until the tick's own lookup says the session is
%% gone, so the next tick cannot find it.
deregister_sync(Agent, Spy) ->
    ok = yuzu_gw_registry:deregister_agent(Agent),
    Spy ! stop,
    Wait = fun Loop(0) -> erlang:error({session_still_registered, Agent});
               Loop(N) -> case yuzu_gw_registry:lookup_local_session(Agent) of
                              error -> ok;
                              _     -> timer:sleep(5), Loop(N - 1)
                          end
           end,
    Wait(400).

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
    %% at 61, 121, ... 721 s: twelve, one a minute, and no sixth that never goes
    ?assertEqual(12, Sent),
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
     || {A, R} <- lists:zip(lists:sublist(Agents, 3), [too_large, rejected, unavailable])],
    ?assertEqual(0, yuzu_gw_guardian_store:owed_count()),
    ?assertEqual([], signals()),
    %% the fourth is `poison': the gateway's own inference, so returned and owed (#10803,
    %% the owner's ruling), held by the call that made its row, like the fifth, a ttl; the
    %% tick a second later has nothing to add
    ok = yuzu_gw_guardian:give_up(lists:nth(4, Agents), poison),
    ?assertEqual([{lists:nth(4, Agents), hold, false}], signals()),
    ok = yuzu_gw_guardian:give_up(lists:last(Agents), ttl),
    ?assertEqual([{lists:last(Agents), hold, false}], signals()),
    ?assertEqual(2, yuzu_gw_guardian_store:owed_count()),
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

%% #10803. The upstream process reads a shared failure (two failing heads, no
%% report delivered after them) as a gate that admits a probe: one replay, to the agent owed
%% longest, and the next not before 30 s after it. The probe's pace is the tick state's.
a_probe_gate_lets_one_replay_through_per_30_s() ->
    [session(agent(I)) || I <- lists:seq(1, 5)],
    [ok = yuzu_gw_guardian_store:mark_owed(agent(I), I) || I <- lists:seq(1, 5)],
    Probe = (open())#{probe => true},
    Replays = fun() -> [A || {A, replay, _} <- signals()] end,
    S1 = tick(?SEC, Probe, yuzu_gw_guardian_signal:new()),
    ?assertEqual([agent(1)], Replays()),
    %% not again inside the 30 s, however often the tick runs
    S2 = lists:foldl(fun(T, S) -> tick(T * ?SEC, Probe, S) end, S1, lists:seq(2, 30)),
    ?assertEqual([], Replays()),
    S3 = tick(31 * ?SEC, Probe, S2),
    ?assertEqual([agent(2)], Replays()),
    %% a closed gate sends no probe and starts no clock
    S4 = tick(62 * ?SEC, closed, S3),
    ?assertEqual([], Replays()),
    %% an open gate is not paced by the probe: every agent ready goes
    _ = tick(63 * ?SEC, ?OPEN, S4),
    ?assertEqual([agent(3), agent(4), agent(5)], lists:sort(Replays())),
    %% a probe that could not be sent (no room) does not start the clock
    [session(agent(I)) || I <- lists:seq(6, 7)],
    [ok = yuzu_gw_guardian_store:mark_owed(agent(I), I) || I <- lists:seq(6, 7)],
    NoRoom = Probe#{max => 100},
    S5 = tick(64 * ?SEC, NoRoom, yuzu_gw_guardian_signal:new()),
    ?assertEqual([], Replays()),
    _ = tick(65 * ?SEC, Probe, S5),
    ?assertEqual([agent(6)], Replays()).

replay_honours_not_before() ->
    _ = session(agent(1)),
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), 0),
    {ok, _} = yuzu_gw_guardian_store:ask(agent(1), <<"gwg-test-ask">>, 100),
    %% given up again 5 s after its replay, and the round ends: done finds the generation
    %% moved on, so it is unclean: round 1, held back 60 s, and a hold goes with it
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), 5000),
    {ok, _} = yuzu_gw_guardian_store:done(agent(1), <<"gwg-test-ask">>, 5000, <<"gwg-h">>),
    ?assertMatch(#{state := owed, rounds := 1, not_before_ms := 65000}, owed(agent(1))),
    S0 = yuzu_gw_guardian_signal:new(),
    S1 = tick(64 * ?SEC, ?OPEN, S0),
    ?assertEqual([], signals()),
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
    ?assertEqual(450, yuzu_gw_guardian_store:owed_count()),
    ?assertEqual(200, yuzu_gw_guardian_store:asked_count()),
    S2 = tick(2 * ?SEC, ?WIDE, S1),
    ?assertEqual(200, length([x || {_, replay, _} <- signals()])),
    _ = tick(3 * ?SEC, ?WIDE, S2),
    ?assertEqual(50, length([x || {_, replay, _} <- signals()])),
    ?assertEqual(450, yuzu_gw_guardian_store:asked_count()),
    ?assertEqual(0, length(yuzu_gw_guardian_store:owed_rows())).

%% The room (#10803, node level): each agent holding a round counts as a full tail, 384
%% entries and 768 KiB, and that count IS the count of rows in state `asked'. With the
%% hold already holding some, the room is what is left under half of each bound.
reservation_bounds_the_replays() ->
    Agents = [agent(I) || I <- lists:seq(1, 40)],
    [session(A) || A <- Agents],
    Fresh = fun() ->
                [yuzu_gw_guardian_store:delete_owed(owed(A)) || A <- Agents],
                [ok = yuzu_gw_guardian_store:mark_owed(agent(I), I) || I <- lists:seq(1, 40)],
                _ = signals()
            end,
    Fresh(),
    E = yuzu_gw_guardian_signal:reserve_entries(),
    B = yuzu_gw_guardian_signal:reserve_bytes(),
    ?assertEqual({384, 786432}, {E, B}),
    S0 = yuzu_gw_guardian_signal:new(),
    %% by entries: half of 10 * 384 + 200 is 5 tails + 100, less 100 held: 5 of them
    ByEntries = #{held => 100, bytes => 0, max => 10 * 384 + 100 + 100, max_bytes => 1 bsl 40},
    S1 = tick(?SEC, ByEntries, S0),
    ?assertEqual(5, length([x || {_, replay, _} <- signals()])),
    ?assert(100 + 5 * E =< maps:get(max, ByEntries) div 2),
    ?assert(100 + 6 * E > maps:get(max, ByEntries) div 2),
    %% a second tick finds the room used by the reservations
    S2 = tick(2 * ?SEC, ByEntries, S1),
    ?assertEqual([], [x || {_, replay, _} <- signals()]),
    ?assertEqual(5, yuzu_gw_guardian_signal:reserved(S2)),
    ?assertEqual(5, yuzu_gw_guardian_store:asked_count()),
    %% the reservation is the rows, so a tick state that knows nothing of them sees it too
    S2b = tick(3 * ?SEC, ByEntries, yuzu_gw_guardian_signal:new()),
    ?assertEqual([], [x || {_, replay, _} <- signals()]),
    ?assertEqual(5, yuzu_gw_guardian_signal:reserved(S2b)),
    %% by bytes: an 8 MiB budget has room for 5 tails (half is 4 MiB), none if 4 MiB are held
    Fresh(),
    ByBytes = #{held => 0, bytes => 0, max => 250000, max_bytes => 8388608},
    S3 = tick(4 * ?SEC, ByBytes, yuzu_gw_guardian_signal:new()),
    ?assertEqual(5, length([x || {_, replay, _} <- signals()])),
    ?assertEqual(5, yuzu_gw_guardian_signal:reserved(S3)),
    Fresh(),
    Full = #{held => 0, bytes => 4194304, max => 250000, max_bytes => 8388608},
    S4 = tick(5 * ?SEC, Full, yuzu_gw_guardian_signal:new()),
    ?assertEqual([], [x || {_, replay, _} <- signals()]),
    ?assertEqual(0, yuzu_gw_guardian_signal:reserved(S4)).

%% The room, agent level: an agent that still holds its own frames (its own entries plus a
%% tail within the per-agent cap, its own bytes plus 768 KiB within its byte share) waits a
%% tick and is not refused or asked; the agent behind it in line takes the slot.
an_agent_still_draining_waits() ->
    [session(agent(I)) || I <- [1, 2, 3]],
    [ok = yuzu_gw_guardian_store:mark_owed(agent(I), I) || I <- [1, 2, 3]],
    %% agent 1, the oldest, holds 200 frames: 200 + 384 passes the default cap of 512
    [{ok, _} = yuzu_gw_guardian_store:admit(agent(1), #{payload => <<1>>}, 0) || _ <- lists:seq(1, 200)],
    ?assert(yuzu_gw_guardian_store:agent_count(agent(1)) + 384
                > maps:get(max_per_agent, yuzu_gw_guardian_store:limits())),
    %% room for ONE new round only: the slot goes to agent 2, not to the draining agent 1
    Gate = (open())#{max => 2 * 384 + 2 * 200 + 2},
    S1 = tick(?SEC, Gate#{held => 200}, yuzu_gw_guardian_signal:new()),
    ?assertEqual([{agent(2), replay, false}], [S || {_, replay, _} = S <- signals()]),
    ?assertEqual({owed, asked, owed}, {state_of(agent(1)), state_of(agent(2)), state_of(agent(3))}),
    %% its frames leave: it is asked the next tick it has room
    [yuzu_gw_guardian_store:delete(maps:get(seq, E)) || E <- yuzu_gw_guardian_store:scan()],
    _ = tick(2 * ?SEC, (open())#{max => 4 * 384 + 2}, S1),
    ?assertEqual(asked, state_of(agent(1))),
    %% by bytes: an agent holding more than its byte share minus a tail waits too
    ok = yuzu_gw_guardian_store:mark_owed(agent(4), 4),
    _ = session(agent(4)),
    #{max_bytes := MaxBytes} = yuzu_gw_guardian_store:limits(),
    Share = yuzu_gw_guardian_store:agent_bytes_limit(MaxBytes),
    Big = #{payload => binary:copy(<<7>>, 100000)},
    [{ok, _} = yuzu_gw_guardian_store:admit(agent(4), Big, 0)
     || _ <- lists:seq(1, (Share - 786432) div 100000 + 2)],
    ?assert(yuzu_gw_guardian_store:agent_bytes(agent(4)) + 786432 > Share),
    _ = signals(),
    _ = tick(3 * ?SEC, open(), yuzu_gw_guardian_signal:new()),
    ?assertEqual([], [X || {A, replay, _} = X <- signals(), A =:= agent(4)]),
    ?assertEqual(owed, state_of(agent(4))).

%% UP-22: the reservation is a count of rows, not of what one process remembers. It is the
%% asked rows after a restart of the tick state, a give-up that arrives mid-round (the old
%% build dropped it there) and a lost message; it ends only when the round does.
the_reservation_is_the_asked_rows() ->
    Agents = [agent(I) || I <- lists:seq(1, 6)],
    [session(A) || A <- Agents],
    [ok = yuzu_gw_guardian_store:mark_owed(A, 1) || A <- Agents],
    S1 = tick(10 * ?SEC, ?OPEN, yuzu_gw_guardian_signal:new()),
    ?assertEqual(6, yuzu_gw_guardian_signal:reserved(S1)),
    ?assertEqual(6, reserved_gauge()),
    %% a restarted process: the same reservation
    S2 = tick(11 * ?SEC, ?OPEN, yuzu_gw_guardian_signal:new()),
    ?assertEqual(6, yuzu_gw_guardian_signal:reserved(S2)),
    %% a give-up arrives for agent 1 mid-round: the reservation stays (UP-22)
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), 12 * ?SEC),
    ?assertEqual(6, yuzu_gw_guardian_signal:reserved(tick(12 * ?SEC, ?OPEN, S2))),
    %% each way a round ends gives its room back, and only its own
    Id = fun(A) -> maps:get(ask_id, owed(A)) end,
    {ok, _} = yuzu_gw_guardian_store:done(agent(2), Id(agent(2)), 13 * ?SEC, <<"gwg-h">>),
    {ok, _} = yuzu_gw_guardian_store:release_ask(agent(3), Id(agent(3)), 43 * ?SEC),
    {ok, _} = yuzu_gw_guardian_store:no_custody(agent(4)),
    true = yuzu_gw_guardian_store:delete_owed(owed(agent(5))),
    S3 = tick(14 * ?SEC, closed, S2),
    ?assertEqual(2, yuzu_gw_guardian_signal:reserved(S3)),
    ?assertEqual(2, reserved_gauge()),
    %% and a round that times out
    _ = tick(10 * ?SEC + 180 * ?SEC, closed, S3),
    ?assertEqual(0, reserved_gauge()),
    _ = signals().

%%%===================================================================
%%% replay: answered, silent
%%%===================================================================

%% FLIPPED (UP-17, sec-2): a frame of the agent admitted after the replay used to end the
%% round as answered (and a frame the agent had been sending anyway did it too). The answer
%% is the agent's own reply, so a frame changes nothing about the round; it only keeps a round
%% that is still alive from timing out at 60 s, up to 180 s.
a_frame_after_the_replay_answers_it() ->
    _ = session(agent(1)),
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), 0),
    {ok, Old} = yuzu_gw_guardian_store:admit(agent(1), #{payload => <<1>>}, 0),
    T0 = ?SEC,
    S1 = tick(T0, ?OPEN, yuzu_gw_guardian_signal:new()),
    ?assertEqual([{agent(1), replay, false}], signals()),
    %% a frame admitted after the replay (the agent resending): not an answer
    {ok, New} = yuzu_gw_guardian_store:admit(agent(1), #{payload => <<2>>}, T0 + 1000),
    S2 = yuzu_gw_guardian_signal:note_frame(agent(1), New, T0 + 30000, S1),
    S2b = yuzu_gw_guardian_signal:note_frame(agent(1), Old, T0 + 31000, S2),
    S3 = tick(T0 + 40000, ?OPEN, S2b),
    ?assertEqual([], signals()),
    ?assertEqual(asked, state_of(agent(1))),
    ?assertEqual(1, yuzu_gw_guardian_signal:reserved(S3)),
    ?assertEqual(1, yuzu_gw_guardian_store:owed_count()),
    %% 60 s after the ask with a frame at 31 s: not timed out at 60 s, nor at 90 s ...
    S4 = tick(T0 + 60000, ?OPEN, S3),
    ?assertEqual(asked, state_of(agent(1))),
    S5 = tick(T0 + 90998, ?OPEN, S4),
    ?assertEqual(asked, state_of(agent(1))),
    %% ... but 60 s after the last frame it is
    S6 = tick(T0 + 91000, ?OPEN, S5),
    ?assertMatch(#{state := owed, unanswered := 1}, owed(agent(1))),
    ?assertEqual([{agent(1), hold, true}], signals()),
    _ = S6,
    %% a frame stream that never stops: the 180 s bound ends the round whatever came
    ok = yuzu_gw_guardian_store:mark_owed(agent(2), 0),
    _ = session(agent(2)),
    T1 = 1000 * ?SEC,
    Sa = tick(T1, ?OPEN, yuzu_gw_guardian_signal:new()),
    ?assertEqual([{agent(2), replay, false}], [X || {A, _, _} = X <- signals(), A =:= agent(2)]),
    Sb = lists:foldl(fun(At, S) ->
                         S10 = yuzu_gw_guardian_signal:note_frame(agent(2), 1, T1 + At, S),
                         tick(T1 + At + 1, ?OPEN, S10)
                     end, Sa, lists:seq(30000, 170000, 30000)),
    ?assertEqual(asked, state_of(agent(2))),
    _ = tick(T1 + 180000, ?OPEN, Sb),
    ?assertMatch(#{state := owed, unanswered := 1}, owed(agent(2))).

%% FLIPPED CH-17 (UP-16): silence used to delete the row after the third replay; "no answer" is
%% not "keeps no copy". A replay with no reply in 60 s goes back to owed, the agent is held
%% (the replay may have ended its earlier hold), it is asked again after a backoff of at most five minutes, and the
%% row is never deleted for silence, however many times.
silence_retries_then_ends_the_row() ->
    _ = session(agent(1)),
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), 0),
    S1 = tick(?SEC, ?OPEN, yuzu_gw_guardian_signal:new()),
    ?assertEqual([{agent(1), replay, false}], signals()),
    %% one ms short of 60 s: still waiting
    S1b = tick(?SEC + 59999, ?OPEN, S1),
    ?assertEqual([], signals()),
    ?assertEqual(asked, state_of(agent(1))),
    %% 60 s: back to owed, held, counted, and not asked in the same tick (30 s backoff)
    S2 = tick(?SEC + 60000, ?OPEN, S1b),
    ?assertEqual([{agent(1), hold, true}], signals()),
    ?assertMatch(#{state := owed, unanswered := 1, rounds := 0, not_before_ms := 90999 + 0 + 1,
                   hold_acked := false}, owed(agent(1))),
    ?assertEqual(1, unanswered()),
    S3 = tick(?SEC + 90000, ?OPEN, S2),
    ?assertEqual([{agent(1), replay, true}], signals()),
    %% ten more rounds of silence at the longest wait: the row is always there (the rounds are
    %% counted by the row's own AskMs, so the test does not wait on the spy each second)
    {_, AskMs} = lists:foldl(fun(T, {S, Seen}) ->
                                     S9 = tick(?SEC + 90000 + T * ?SEC, ?OPEN, S),
                                     case owed(agent(1)) of
                                         #{state := asked, ask_ms := M} -> {S9, lists:usort([M | Seen])};
                                         _                              -> {S9, Seen}
                                     end
                             end, {S3, []}, lists:seq(1, 4000)),
    ?assert(length(AskMs) >= 10),
    ?assertMatch(#{unanswered := U} when U >= 10, owed(agent(1))),
    ?assert(unanswered() >= 10),
    ?assertNotEqual(none, owed(agent(1))).

%% CH-17, the other half: after an outage the gate reopens and an agent whose replays went
%% unanswered (a channel that dropped them) is asked again within five minutes of the last
%% timeout, whatever its count of unanswered rounds.
an_unanswered_agent_is_asked_within_five_minutes() ->
    _ = session(agent(1)),
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), 0),
    {_, Asks0} = lists:foldl(
              fun(T, {S, Seen}) ->
                      S1 = tick(T * ?SEC, ?OPEN, S),
                      case owed(agent(1)) of
                          #{state := asked, ask_ms := M} -> {S1, lists:usort([M | Seen])};
                          _                              -> {S1, Seen}
                      end
              end, {yuzu_gw_guardian_signal:new(), []}, lists:seq(1, 7200)),
    Asks = [M div ?SEC || M <- Asks0],
    ?assert(length(Asks) >= 10),
    Gaps = [B - A || {A, B} <- lists:zip(lists:droplast(Asks), tl(Asks))],
    %% 60 s to time out plus at most 300 s of backoff, plus the tick's second
    ?assert(lists:max(Gaps) =< 60 + 300 + 1),
    ?assertNotEqual(none, owed(agent(1))).

%% An answer (done, applied to the row by the session) ends the round and clears the
%% unanswered count.
an_answer_resets_the_silent_count() ->
    _ = session(agent(1)),
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), 0),
    S1 = tick(?SEC, ?OPEN, yuzu_gw_guardian_signal:new()),
    S2 = tick(?SEC + 60000, ?OPEN, S1),
    S3 = tick(?SEC + 100000, ?OPEN, S2),
    ?assertEqual([{agent(1), replay, false}, {agent(1), hold, true}, {agent(1), replay, true}],
                 signals()),
    ?assertMatch(#{unanswered := 1}, owed(agent(1))),
    %% the second replay is answered
    #{ask_id := Ask} = owed(agent(1)),
    {ok, #{state := settled, unanswered := 0}} =
        yuzu_gw_guardian_store:done(agent(1), Ask, ?SEC + 101000, <<"gwg-h">>),
    S4 = tick(?SEC + 400000, ?OPEN, S3),
    ?assertEqual([], signals()),
    ?assertEqual(0, yuzu_gw_guardian_signal:reserved(S4)),
    ?assertEqual(settled, state_of(agent(1))),
    %% given up again much later (a new episode): asked again, from a clean count
    T1 = ?SEC + 2000001,
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), T1),
    _ = tick(T1, ?OPEN, S4),
    ?assertEqual([{agent(1), replay, false}], [X || {_, replay, _} = X <- signals()]),
    ?assertMatch(#{state := asked, unanswered := 0}, owed(agent(1))).

%% Row 15 (UP-15): a signal that finds no session is not a verdict on the row. The row stays
%% (the session may be inside an owner restart, 22 s at worst), nothing is reserved, nothing
%% is sent, and after 600 s of unbroken absence the tick deletes the row it read and counts
%% that. The clock starts at the first tick that finds the session missing.
an_absent_session_keeps_the_row_for_600_s() ->
    ok = yuzu_gw_guardian_store:mark_owed(agent(9), 0),
    S1 = lists:foldl(fun(T, S) -> tick(T * ?SEC, ?OPEN, S) end,
                     yuzu_gw_guardian_signal:new(), lists:seq(1, 600)),
    ?assertMatch(#{state := owed, gen := 1}, owed(agent(9))),
    ?assertEqual(0, yuzu_gw_guardian_signal:reserved(S1)),
    ?assertEqual([], signals()),
    ?assertEqual(0, dropped(absent)),
    %% 600 s after the first tick that missed it (the one at 1 s): gone, once, counted
    S2 = tick(601 * ?SEC, ?OPEN, S1),
    ?assertEqual(none, owed(agent(9))),
    ?assertEqual(1, dropped(absent)),
    _ = tick(602 * ?SEC, ?OPEN, S2),
    ?assertEqual(1, dropped(absent)),
    %% the closed gate holds only: the same rule
    ok = yuzu_gw_guardian_store:mark_owed(agent(8), 1000 * ?SEC),
    S3 = lists:foldl(fun(T, S) -> tick(T * ?SEC, closed, S) end,
                     yuzu_gw_guardian_signal:new(), lists:seq(1001, 1600)),
    ?assertMatch(#{state := owed}, owed(agent(8))),
    _ = tick(1601 * ?SEC, closed, S3),
    ?assertEqual(none, owed(agent(8))),
    ?assertEqual(2, dropped(absent)).

%% The 300 s is the agent's kMaxReconnectDelaySecs (agents/core reconnect_backoff.hpp).
the_owed_absence_limit_outlasts_the_agents_reconnect_wait() ->
    ?assertEqual(600000, yuzu_gw_guardian_signal:owed_absent_ms()),
    ?assertEqual(120000, yuzu_gw_guardian_signal:absent_ms()),
    ?assert(yuzu_gw_guardian_signal:owed_absent_ms() > 300000).

the_absence_clock_restarts_when_the_session_returns() ->
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), 0),
    S1 = lists:foldl(fun(T, S) -> tick(T * ?SEC, closed, S) end,
                     yuzu_gw_guardian_signal:new(), lists:seq(1, 100)),
    ?assertMatch(#{state := owed}, owed(agent(1))),
    %% the session is back for one tick: a hold goes
    Spy = session(agent(1)),
    S2 = tick(101 * ?SEC, closed, S1),
    ?assertEqual([{agent(1), hold, false}], signals()),
    ok = deregister_sync(agent(1), Spy),
    %% gone again: 600 s from the first miss AFTER the return, not from the first one. The
    %% clock looks for a session on every tick (R2: a row that is not hold-due is reaped by it
    %% too), so the new absence starts at the next tick, 102 s.
    S3 = lists:foldl(fun(T, S) -> tick(T * ?SEC, closed, S) end, S2, lists:seq(102, 701)),
    ?assertMatch(#{state := owed}, owed(agent(1))),
    _ = tick(702 * ?SEC, closed, S3),
    ?assertEqual(none, owed(agent(1))),
    ?assertEqual(1, dropped(absent)).

%%%===================================================================
%%% R2: the candidate window and the reaper (erl2-1, perf2-2, sec2-2)
%%%===================================================================

%% An owed row made by the session of Agent, with the hold it was sent (so a tick finds it due
%% again only after 60 s) and, when Acked, acknowledged.
owed_with_hold(Agent, Peer, SinceMs, Acked) ->
    Hold = <<"gwg-h-", Agent/binary>>,
    {ok, created, _} = yuzu_gw_guardian_store:mark(Agent, #{session => <<"s-", Agent/binary>>,
                                                            peer => Peer, from => upstream},
                                                   SinceMs, Hold),
    Acked andalso ({ok, _} = yuzu_gw_guardian_store:ack_hold(Agent, Hold)),
    ok.

gone_agent(I) -> iolist_to_binary(["sig-gone-", integer_to_list(I)]).

%% Bench scenario of erl2-1 (gov-prb/erl/bench/reap.erl): 250 acknowledged rows of agents with no
%% session, every one older than the one live agent's. The 200 oldest ready rows used to be the
%% window, so the live agent was never asked; and an acknowledged row never reached the reaper.
absent_acked_rows_do_not_take_the_window() ->
    [ok = owed_with_hold(gone_agent(I), <<"10.0.0.2">>, I, true) || I <- lists:seq(1, 250)],
    _ = session(agent(1)),
    ok = owed_with_hold(agent(1), <<"10.0.0.3">>, 1000, false),
    S1 = tick(2 * ?SEC, ?OPEN, yuzu_gw_guardian_signal:new()),
    %% the live agent is asked on the FIRST tick
    ?assertEqual([{agent(1), replay, false}], [X || {_, replay, _} = X <- signals()]),
    ?assertMatch(#{state := asked}, owed(agent(1))),
    %% 600 s of unbroken absence from that tick: every acknowledged row of a gone agent goes,
    %% counted, and the live agent's row stays
    S2 = lists:foldl(fun(T, S) -> tick(T * ?SEC, ?OPEN, S) end, S1, lists:seq(3, 601)),
    ?assertEqual(0, dropped(absent)),
    _ = tick(602 * ?SEC, ?OPEN, S2),
    ?assertEqual(250, dropped(absent)),
    [?assertEqual(none, owed(gone_agent(I))) || I <- [1, 100, 250]],
    ?assertNotEqual(none, owed(agent(1))).

%% perf2-2: a sessionless row that is not acknowledged took a hold slot (500) and a replay slot
%% (200) before the session was looked at.
sessionless_rows_do_not_take_the_window() ->
    %% their holds were sent at 0 and are all due at 70 s; the live agent's was sent later, so
    %% it sorts after every one of them
    [ok = owed_with_hold(gone_agent(I), <<"10.0.0.2">>, I, false) || I <- lists:seq(1, 1200)],
    _ = session(agent(1)),
    {ok, created, _} = yuzu_gw_guardian_store:mark(agent(1), #{session => <<"s-", (agent(1))/binary>>,
                                                               peer => <<"10.0.0.3">>, from => upstream},
                                                   5000, <<"gwg-live">>),
    _ = tick(70 * ?SEC, ?OPEN, yuzu_gw_guardian_signal:new()),
    Sent = signals(),
    ?assert(lists:member({agent(1), replay, false}, Sent)),
    %% asked first, so no hold is due for it; the next hold of the agent is a minute on
    #{ask_id := _} = owed(agent(1)),
    ?assertEqual(asked, state_of(agent(1))),
    %% the hold window alone: the replay is not asked (closed gate), the live row is still sent
    %% its hold, whatever the 1,200 older rows are
    ok = yuzu_gw_guardian_store:mark_owed(agent(2), 6000),
    _ = session(agent(2)),
    {ok, _} = yuzu_gw_guardian_store:stamp_hold(owed(agent(2)), <<"gwg-live-2">>, 6000),
    _ = tick(100 * ?SEC, closed, yuzu_gw_guardian_signal:new()),
    ?assert(lists:member({agent(2), hold, true}, signals())).

%% Candidates that fail the room test used to stay in the 200-row window, tick after tick: an
%% agent whose peer has no room for another tail must not keep the agents behind it waiting.
rows_without_room_do_not_take_the_replay_window() ->
    %% the peer share of a 1,000-entry hold is 768 entries, and 400 held entries of the peer
    %% leave no room for even one more tail (400 + 384 > 768)
    application:set_env(yuzu_gw, guardian_hold_max, 1000),
    yuzu_gw_guardian_store:delete_table(),
    ok = yuzu_gw_guardian_store:ensure_table(),
    Same = <<"198.51.100.9">>,
    Origin = #{session => undefined, peer => Same},
    [{ok, _} = yuzu_gw_guardian_store:admit(<<"other">>, #{plugin => <<"__guard__">>, payload => <<N:32>>},
                                            Origin, 0) || N <- lists:seq(1, 400)],
    %% 250 live agents of that peer, owed longest, then one agent on another address
    [begin
         A = gone_agent(I),
         _ = session(A),
         ok = yuzu_gw_guardian_store:mark_owed(A, Origin, I)
     end || I <- lists:seq(1, 250)],
    _ = session(agent(1)),
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), #{session => undefined, peer => <<"203.0.113.1">>},
                                          5000),
    _ = tick(61 * ?SEC, wide(), yuzu_gw_guardian_signal:new()),
    ?assertEqual([{agent(1), replay, false}], [R || {_, replay, _} = R <- signals()]),
    application:unset_env(yuzu_gw, guardian_hold_max).

%% Rows that are not acknowledged are reaped by the same clock as before; the rows the old
%% pass never looked at (acknowledged, no_custody) are reaped by it too, 120 s after the first
%% tick that found no session for them; a live session's row is never deleted by silence.
the_reaper_covers_acked_and_no_custody_rows_of_absent_agents() ->
    ok = owed_with_hold(gone_agent(1), <<"10.0.0.2">>, 0, true),
    ok = owed_with_hold(gone_agent(2), <<"10.0.0.2">>, 0, false),
    ok = owed_with_hold(gone_agent(3), <<"10.0.0.2">>, 0, false),
    {ok, #{state := no_custody}} = yuzu_gw_guardian_store:no_custody(gone_agent(3)),
    _ = session(agent(1)),
    ok = owed_with_hold(agent(1), <<"10.0.0.3">>, 0, true),
    _ = session(agent(2)),
    ok = owed_with_hold(agent(2), <<"10.0.0.3">>, 0, false),
    {ok, #{state := no_custody}} = yuzu_gw_guardian_store:no_custody(agent(2)),
    S1 = lists:foldl(fun(T, S) -> tick(T * ?SEC, closed, S) end,
                     yuzu_gw_guardian_signal:new(), lists:seq(1, 120)),
    [?assertNotEqual(none, owed(gone_agent(I))) || I <- [1, 2, 3]],
    ?assertEqual(0, dropped(absent)),
    S2 = tick(121 * ?SEC, closed, S1),
    %% only the no_custody row goes at 120 s; the rows that still owe a replay outlast the
    %% agent's longest reconnect wait (300 s) and go at 600 s
    ?assertEqual(none, owed(gone_agent(3))),
    ?assertEqual(1, dropped(absent)),
    S3 = lists:foldl(fun(T, S) -> tick(T * ?SEC, closed, S) end, S2, lists:seq(122, 600)),
    [?assertNotEqual(none, owed(gone_agent(I))) || I <- [1, 2]],
    S4 = tick(601 * ?SEC, closed, S3),
    [?assertEqual(none, owed(gone_agent(I))) || I <- [1, 2]],
    ?assertEqual(3, dropped(absent)),
    %% a live session is silent for ten more minutes: nothing of it is deleted
    _ = lists:foldl(fun(T, S) -> tick(T * ?SEC, closed, S) end, S4, lists:seq(602, 1300)),
    ?assertMatch(#{state := owed, hold_acked := true}, owed(agent(1))),
    ?assertMatch(#{state := no_custody}, owed(agent(2))),
    ?assertEqual(3, dropped(absent)).

the_reaper_clock_restarts_and_ignores_an_unavailable_registry() ->
    ok = owed_with_hold(gone_agent(1), <<"10.0.0.2">>, 0, true),
    ok = owed_with_hold(gone_agent(2), <<"10.0.0.2">>, 0, true),
    %% 100 s of absence, then the session of agent 1 is back for one tick
    S1 = lists:foldl(fun(T, S) -> tick(T * ?SEC, closed, S) end,
                     yuzu_gw_guardian_signal:new(), lists:seq(1, 100)),
    Spy = session(gone_agent(1)),
    S2 = tick(101 * ?SEC, closed, S1),
    ok = deregister_sync(gone_agent(1), Spy),
    %% 600 s from the FIRST miss: agent 2 (missing since tick 1) goes at 601, agent 1, whose
    %% clock the session's return cleared, 600 s after its own first miss, at 702
    S3 = lists:foldl(fun(T, S) -> tick(T * ?SEC, closed, S) end, S2, lists:seq(102, 600)),
    S4 = tick(601 * ?SEC, closed, S3),
    ?assertEqual(none, owed(gone_agent(2))),
    ?assertNotEqual(none, owed(gone_agent(1))),
    S5 = lists:foldl(fun(T, S) -> tick(T * ?SEC, closed, S) end, S4, lists:seq(602, 701)),
    ?assertNotEqual(none, owed(gone_agent(1))),
    S6 = tick(702 * ?SEC, closed, S5),
    ?assertEqual(none, owed(gone_agent(1))),
    %% a registry that answers `unavailable' is no evidence of absence: no clock starts, and the
    %% one running is cleared (so the 600 s count again from the first miss after it)
    ok = owed_with_hold(gone_agent(3), <<"10.0.0.2">>, 0, true),
    ok = meck:new(yuzu_gw_registry, [passthrough, no_link]),
    try
        ok = meck:expect(yuzu_gw_registry, lookup_local_session, fun(_) -> {error, unavailable} end),
        S7 = lists:foldl(fun(T, S) -> tick(T * ?SEC, closed, S) end, S6, lists:seq(703, 1500)),
        ?assertNotEqual(none, owed(gone_agent(3))),
        ok = meck:expect(yuzu_gw_registry, lookup_local_session, fun(_) -> error end),
        S8 = lists:foldl(fun(T, S) -> tick(T * ?SEC, closed, S) end, S7, lists:seq(1501, 2100)),
        ?assertNotEqual(none, owed(gone_agent(3))),
        _ = tick(2101 * ?SEC, closed, S8),
        ?assertEqual(none, owed(gone_agent(3)))
    after
        meck:unload(yuzu_gw_registry)
    end.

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

%% #10803: the cast names the session the row belongs to, so a session that is not that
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

%% FLIPPED CH-18 (UP-23): the old tick adopted every asked row as "replayed at the row's stamp"
%% and could ask an agent again 35 s later while its round was alive. Nothing is adopted now:
%% an asked row times out from its own AskMs, a settled row is asked by nobody, and the new
%% process re-asks nobody early.
restart_adopts_replayed_rows() ->
    _ = session(agent(1)),
    _ = session(agent(2)),
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), 0),
    {ok, _} = yuzu_gw_guardian_store:ask(agent(1), <<"gwg-test-ask">>, 1000),
    %% agent 2: settled at minute 5
    ok = yuzu_gw_guardian_store:mark_owed(agent(2), 0),
    {ok, _} = yuzu_gw_guardian_store:ask(agent(2), <<"gwg-test-ask">>, 1000),
    {ok, #{state := settled}} = yuzu_gw_guardian_store:done(agent(2), <<"gwg-test-ask">>,
                                                            300 * ?SEC, <<"gwg-h">>),
    %% a new process at minute 20: nothing for either of them
    T = 1200 * ?SEC,
    ok = yuzu_gw_guardian_store:mark_owed(agent(3), T - 100 * ?SEC),
    _ = session(agent(3)),
    {ok, _} = yuzu_gw_guardian_store:ask(agent(3), <<"gwg-test-ask">>, T - 30 * ?SEC),
    S1 = tick(T, ?OPEN, yuzu_gw_guardian_signal:new()),
    %% agent 1's round is 20 minutes old: timed out at once (a hold, not a replay), and agent 3's,
    %% asked 30 s before, is left to run
    ?assertEqual([{agent(1), hold, true}], signals()),
    ?assertEqual({owed, settled, asked}, {state_of(agent(1)), state_of(agent(2)), state_of(agent(3))}),
    ?assertEqual(1, yuzu_gw_guardian_signal:reserved(S1)),
    %% agent 3 times out at its AskMs + 60 s, not before
    S2 = tick(T + 29999, ?OPEN, S1),
    ?assertEqual(asked, state_of(agent(3))),
    _ = tick(T + 30000, ?OPEN, S2),
    ?assertEqual(owed, state_of(agent(3))),
    ?assertEqual(settled, state_of(agent(2))),
    _ = signals().

the_owed_count_falls() ->
    Agents = [agent(I) || I <- lists:seq(1, 4)],
    [session(A) || A <- Agents],
    [ok = yuzu_gw_guardian_store:mark_owed(A, 0) || A <- Agents],
    ?assertEqual(4, yuzu_gw_guardian_store:owed_count()),
    %% a replay does NOT take an agent out of the count: the round is out, the reports are not
    %% in yet
    S1 = tick(?SEC, (open())#{max => 2 * 384 * 2 + 1}, yuzu_gw_guardian_signal:new()),
    ?assertEqual(2, length([x || {_, replay, _} <- signals()])),
    ?assertEqual(4, yuzu_gw_guardian_store:owed_count()),
    ?assertEqual(2, yuzu_gw_guardian_store:asked_count()),
    %% a row that goes (the absence reaper) takes one
    true = yuzu_gw_guardian_store:delete_owed(owed(lists:last(Agents))),
    ?assertEqual(3, yuzu_gw_guardian_store:owed_count()),
    %% a round that ends clean (done) takes its agent out
    Asked = [A || A <- Agents, state_of(A) =:= asked],
    [A1, A2] = Asked,
    {ok, #{state := settled}} = yuzu_gw_guardian_store:done(A1, maps:get(ask_id, owed(A1)),
                                                            ?SEC + 5000, <<"gwg-h">>),
    ?assertEqual(2, yuzu_gw_guardian_store:owed_count()),
    %% a timeout puts the other one back as owed: still counted
    S2 = tick(?SEC + 60000, closed, S1),
    ?assertEqual(owed, state_of(A2)),
    ?assertEqual(2, yuzu_gw_guardian_store:owed_count()),
    _ = signals(),
    %% the settled row nothing has touched for 30 minutes is swept, and was never in the count
    ?assertEqual(1, yuzu_gw_guardian_store:sweep_owed(?SEC + 1800000)),
    ?assertEqual(2, yuzu_gw_guardian_store:owed_count()),
    _ = S2.

%% Row 7: an agent that answered a signal with a failure keeps no copy: it is sent no hold and
%% no replay for the session, and does not count as owed.
no_custody_is_sent_nothing() ->
    _ = session(agent(1)),
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), 0),
    {ok, #{state := no_custody}} = yuzu_gw_guardian_store:no_custody(agent(1)),
    S1 = lists:foldl(fun(T, S) -> tick(T * ?SEC, ?OPEN, S) end, yuzu_gw_guardian_signal:new(),
                     lists:seq(1, 1000, 7)),
    ?assertEqual([], signals()),
    ?assertEqual(no_custody, state_of(agent(1))),
    ?assertEqual(0, yuzu_gw_guardian_store:owed_count()),
    ?assertEqual(0, yuzu_gw_guardian_signal:reserved(S1)).

%% COD-R3-04: the recovery after a counter repair notes a frame by its ADMISSION time, which can be
%% older than a frame already seen: the stamp keeps the later one, so a round still sending is not
%% timed out at 60 s after the older frame.
an_older_frame_never_moves_the_stamp_back() ->
    _ = session(agent(1)),
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), 0),
    {ok, Seq} = yuzu_gw_guardian_store:admit(agent(1), #{payload => <<1>>}, 0),
    T0 = ?SEC,
    S1 = tick(T0, ?OPEN, yuzu_gw_guardian_signal:new()),
    ?assertEqual([{agent(1), replay, false}], signals()),
    S2 = yuzu_gw_guardian_signal:note_frame(agent(1), Seq, T0 + 50000, S1),
    S3 = yuzu_gw_guardian_signal:note_frame(agent(1), Seq, T0 + 10000, S2),
    S4 = tick(T0 + 70000, ?OPEN, S3),
    ?assertEqual([], signals()),
    ?assertEqual(asked, state_of(agent(1))),
    ?assertEqual(1, yuzu_gw_guardian_signal:reserved(S4)).

note_frame_is_free_for_other_agents() ->
    S = yuzu_gw_guardian_signal:new(),
    ?assert(S =:= yuzu_gw_guardian_signal:note_frame(agent(1), 1, S)),
    ?assertEqual(0, yuzu_gw_guardian_signal:reserved(S)).

%%%===================================================================
%%% S2 at reduced scale (#10803)
%%%===================================================================

%% CH-20 (#10803; UP-18, hp-5). With guardian_hold_max_per_agent at its lowest valid value,
%% 384, the agent's whole tail (384 reports) is admitted by the round the tick asks for, none
%% refused as agent_full, and the round settles at once: the model agent's answer `done' ends it
%% clean (Rounds 0). An agent still holding one of its own reports is not asked (it would not fit
%% on top): it waits a tick and is asked when that frame is gone.
ch20_a_whole_round_completes_at_the_lowest_cap() ->
    application:set_env(yuzu_gw, guardian_hold_max_per_agent, 384),
    yuzu_gw_guardian_store:delete_table(),
    ok = yuzu_gw_guardian_store:ensure_table(),
    ?assertEqual(384, maps:get(max_per_agent, yuzu_gw_guardian_store:limits())),
    A = agent(1),
    session(A),
    Frame = fun(N) -> #{plugin => <<"__guard__">>, action => <<"event">>, payload => <<N:32>>} end,
    {ok, Seq0} = yuzu_gw_guardian_store:admit(A, Frame(0), 0),
    ok = yuzu_gw_guardian_store:mark_owed(A, 0),
    S0 = yuzu_gw_guardian_signal:new(),
    %% one of its own frames is still held: 1 + 384 does not fit in 384, so it waits
    S1 = tick(61 * ?SEC, open(), S0),
    ?assertEqual([{A, hold, false}], signals()),
    ?assertEqual(owed, state_of(A)),
    ok = yuzu_gw_guardian_store:delete(Seq0),
    S2 = tick(62 * ?SEC, open(), S1),
    ?assertEqual([{A, replay, false}], signals()),
    #{ask_id := AskId} = owed(A),
    %% the agent sends its whole tail again, then answers `done'
    Admitted = [yuzu_gw_guardian_store:admit(A, Frame(N), 62 * ?SEC) || N <- lists:seq(1, 384)],
    ?assertEqual({384, 0}, {length([ok || {ok, _} <- Admitted]),
                            length([x || {error, _} <- Admitted])}),
    ?assertMatch({ok, #{state := settled, rounds := 0}},
                 yuzu_gw_guardian_store:done(A, AskId, 63 * ?SEC, <<"gwg-h">>)),
    _ = S2,
    ?assertEqual(384, yuzu_gw_guardian_store:agent_count(A)).

%% #10803: the peer is a third level of the replay room, after the node and
%% the agent. A replay is marked for acknowledgement, so it has half of the peer share. With
%% guardian_hold_max 6144 the share is 1536 entries and half of it is two tails. Three agents
%% at one address are owed; two are asked, the third waits (a tick, and again) until a round ends,
%% while an agent at another address is asked at once. The count of asked rows at the peer is
%% taken inside the tick as each ask is made.
a_replay_needs_room_in_the_peers_share() ->
    application:set_env(yuzu_gw, guardian_hold_max, 6144),
    yuzu_gw_guardian_store:delete_table(),
    ok = yuzu_gw_guardian_store:ensure_table(),
    ?assertMatch(#{entries := 1536}, yuzu_gw_guardian_store:peer_limits()),
    Same = <<"198.51.100.9">>,
    Agents = [agent(I) || I <- lists:seq(1, 4)],
    [session(A) || A <- Agents],
    Origin = fun(Addr) -> #{session => undefined, peer => Addr} end,
    [ok = yuzu_gw_guardian_store:mark_owed(A, Origin(Same), I) || {I, A} <- lists:zip([1, 2, 3], lists:sublist(Agents, 3))],
    ok = yuzu_gw_guardian_store:mark_owed(agent(4), Origin(<<"203.0.113.1">>), 4),
    S1 = tick(61 * ?SEC, wide(), yuzu_gw_guardian_signal:new()),
    ?assertEqual([{agent(1), replay, false}, {agent(2), replay, false}, {agent(4), replay, false}],
                 lists:sort([R || {_, replay, _} = R <- signals()])),
    ?assertEqual(owed, state_of(agent(3))),
    S2 = tick(62 * ?SEC, wide(), S1),
    ?assertEqual([], [R || {_, replay, _} = R <- signals()]),
    %% a round at the peer ends: its tail is free, the third agent is asked
    #{ask_id := Ask1} = owed(agent(1)),
    {ok, _} = yuzu_gw_guardian_store:done(agent(1), Ask1, 63 * ?SEC, <<"gwg-h">>),
    S3 = tick(63 * ?SEC, wide(), S2),
    ?assertEqual([{agent(3), replay, false}], [R || {_, replay, _} = R <- signals()]),
    _ = S3.

%% The peer's own held frames take room too: 300 held leave 768 - 300 = 468 of half the share,
%% which is one tail and not two. With the bound off (divisor 1) the peer is not looked at and every agent is asked.
a_replay_needs_room_for_the_peers_held_frames() ->
    [begin
         application:set_env(yuzu_gw, guardian_hold_max, 6144),
         application:set_env(yuzu_gw, guardian_hold_peer_divisor, Divisor),
         yuzu_gw_guardian_store:delete_table(),
         ok = yuzu_gw_guardian_store:ensure_table(),
         Same = <<"198.51.100.9">>,
         Origin = #{session => undefined, peer => Same},
         [session(agent(I)) || I <- [1, 2]],
         [{ok, _} = yuzu_gw_guardian_store:admit(<<"other">>, #{plugin => <<"__guard__">>, payload => <<N:32>>},
                                                 Origin, 0) || N <- lists:seq(1, 300)],
         [ok = yuzu_gw_guardian_store:mark_owed(agent(I), Origin, I) || I <- [1, 2]],
         tick(61 * ?SEC, wide(), yuzu_gw_guardian_signal:new()),
         ?assertEqual({Divisor, Expected},
                      {Divisor, length([R || {_, replay, _} = R <- signals()])})
     end || {Divisor, Expected} <- [{4, 1}, {1, 2}]],
    application:unset_env(yuzu_gw, guardian_hold_peer_divisor),
    application:unset_env(yuzu_gw, guardian_hold_max).

%% At the smallest share (768 entries, so half is one tail) three owed agents at one address get
%% one replay, not two: every marked frame of the replays that went is admitted.
a_replay_to_one_address_asks_no_more_than_the_hold_takes() ->
    application:set_env(yuzu_gw, guardian_hold_max, 1000),
    yuzu_gw_guardian_store:delete_table(),
    ok = yuzu_gw_guardian_store:ensure_table(),
    Origin = #{session => undefined, peer => <<"198.51.100.9">>},
    Agents = [agent(I) || I <- [1, 2, 3]],
    [session(A) || A <- Agents],
    [ok = yuzu_gw_guardian_store:mark_owed(A, Origin, I) || {I, A} <- lists:zip([1, 2, 3], Agents)],
    S1 = tick(61 * ?SEC, wide(), yuzu_gw_guardian_signal:new()),
    Asked = [A || {A, replay, _} <- signals()],
    Frame = fun(N) -> #{plugin => <<"__guard__">>, payload => <<N:32>>,
                        output => yuzu_gw_guardian_constants:ack_marker()} end,
    Refused = [R || A <- Asked, N <- lists:seq(1, yuzu_gw_guardian_signal:reserve_entries()),
                    {error, R} <- [yuzu_gw_guardian_store:admit(A, Frame(N), Origin, 61 * ?SEC)]],
    ?assertEqual({1, []}, {length(Asked), Refused}),
    _ = tick(62 * ?SEC, wide(), S1),
    ?assertEqual([], [R || {_, replay, _} = R <- signals()]),
    application:unset_env(yuzu_gw, guardian_hold_max).

%% The byte half of the address share: at 8 MiB of hold the share is 2 MiB and half of it takes
%% one tail of bytes (768 KiB), not two, while the default entry cap has room for many.
a_replay_to_one_address_is_bound_by_half_the_bytes() ->
    application:set_env(yuzu_gw, guardian_hold_max_bytes, 8388608),
    yuzu_gw_guardian_store:delete_table(),
    ok = yuzu_gw_guardian_store:ensure_table(),
    ?assertMatch(#{bytes := 2097152}, yuzu_gw_guardian_store:peer_limits()),
    Origin = #{session => undefined, peer => <<"198.51.100.9">>},
    Agents = [agent(I) || I <- [1, 2, 3]],
    [session(A) || A <- Agents],
    [ok = yuzu_gw_guardian_store:mark_owed(A, Origin, I) || {I, A} <- lists:zip([1, 2, 3], Agents)],
    _ = tick(61 * ?SEC, wide(), yuzu_gw_guardian_signal:new()),
    ?assertEqual(1, length([A || {A, replay, _} <- signals()])),
    application:unset_env(yuzu_gw, guardian_hold_max_bytes).

%% Many agents owed at once, the server back: every one replays and sends its frames,
%% the hold never passes half of its bounds counting the reservations, no frame is
%% refused (no queue_full, no bytes_full), and the owed count reaches 0. The frames are
%% real admissions to the real table; the drain is a deletion two ticks after admission.
s2_many_agents_replay_under_the_mark() ->
    N = 600,
    %% A FULL tail per agent (#10803): 384 frames of 2 KiB, what the reservation
    %% (384 entries, 768 KiB) is sized for. With the 20 frames of 4 KiB this test used to send,
    %% a reservation half the size still passed; with these it fails.
    FramesPer = yuzu_gw_guardian_signal:reserve_entries(),
    application:set_env(yuzu_gw, guardian_hold_max_bytes, 8388608),
    yuzu_gw_guardian_store:delete_table(),
    ok = yuzu_gw_guardian_store:ensure_table(),
    Agents = [agent(I) || I <- lists:seq(1, N)],
    [session(A) || A <- Agents],
    [ok = yuzu_gw_guardian_store:mark_owed(A, I) || {I, A} <- lists:zip(lists:seq(1, N), Agents)],
    #{max := Max, max_bytes := MaxBytes} = yuzu_gw_guardian_store:limits(),
    Frame = #{plugin => <<"__guard__">>, payload => binary:copy(<<7>>, 2048)},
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
    %% every agent was replayed, none was asked again (each answered, so each row is settled)
    ?assertEqual(N, length([A || A <- Agents, state_of(A) =:= settled])),
    ?assertEqual(0, unanswered()).

%% One tick per synthetic second. Pending: {the tick the frame is delivered at, Seq}.
s2_loop(_World, _Now, Tick, _Sig, _Pending, _Acc) when Tick >= 3000 ->
    erlang:error({s2_did_not_finish, Tick});
s2_loop(#{max := Max, max_bytes := MaxBytes, frame := Frame, frames_per := FramesPer} = World,
        Now, Tick, Sig, Pending, Acc) ->
    #{count := Held, bytes := Bytes} = yuzu_gw_guardian_store:counts(),
    Gate = #{held => Held, bytes => Bytes, max => Max, max_bytes => MaxBytes},
    Before = yuzu_gw_guardian_store:asked_count(),
    Sig1 = tick(Now, Gate, Sig),
    Reserved = yuzu_gw_guardian_signal:reserved(Sig1),
    %% the replays of this tick (the rows that went to asked), each from its spy
    NewReplays = yuzu_gw_guardian_store:asked_count() - Before,
    Replayed = await_replays(NewReplays),
    ?assertEqual(NewReplays, length(Replayed)),
    {Sig2, New, Bad} =
        lists:foldl(
          fun(A, Outer) ->
              lists:foldl(
                fun(_, {S, Fs, B}) ->
                    case yuzu_gw_guardian_store:admit(A, Frame, Now) of
                        {ok, Seq} -> {yuzu_gw_guardian_signal:note_frame(A, Seq, Now, S),
                                      [{Tick + 2, {frame, Seq}} | Fs], B};
                        {error, _} -> {S, Fs, B + 1}
                    end
                end, Outer, lists:seq(1, FramesPer))
          end, {Sig1, [], 0}, Replayed),
    %% the agent's own answer (done) comes with the end of its resend, as its frames drain
    Answers = [{Tick + 2, {done, A, maps:get(ask_id, owed(A))}} || A <- Replayed],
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
    [ok = yuzu_gw_guardian_store:delete(Seq) || {_, {frame, Seq}} <- Gone],
    [{ok, _} = yuzu_gw_guardian_store:done(A, Ask, Now, <<"gwg-h">>) || {_, {done, A, Ask}} <- Gone],
    Acc1 = Acc#{entries := max(maps:get(entries, Acc), EntriesLoad),
                bytes := max(maps:get(bytes, Acc), BytesLoad),
                refused := maps:get(refused, Acc) + Bad,
                most := max(maps:get(most, Acc), Reserved)},
    case yuzu_gw_guardian_store:owed_count() =:= 0 andalso New =:= [] andalso Stay =:= []
         andalso Answers =:= [] of
        true  -> Acc1#{ticks => Tick};
        false -> s2_loop(World, Now + ?SEC, Tick + 1, Sig2, Answers ++ New ++ Stay, Acc1)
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
%%% command/1 builds only these two; the third, ack, is ack_command/1 (#10803, #11101)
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

%% R1 (sec2-1): a FAILURE is `no_copy' only for the agent's two texts (the strings are the
%% agent's own, agents/core/src/guardian_engine.cpp and agent.cpp), read as a PREFIX; every other
%% failure, and a failure with no or a non-binary output, is `failure', which the session
%% treats as a passing fault. Both key shapes read; an id that is not ours is `other'.
reply_reads_a_failure_by_its_text_test() ->
    Reply = fun(Id, Output) ->
                yuzu_gw_guardian_signal:reply(#{command_id => Id, status => 'FAILURE',
                                                output => Output})
            end,
    Id = <<"gwg-0123456789abcdef">>,
    [?assertEqual({no_copy, Id}, Reply(Id, Text))
     || Text <- [<<"unknown __guard__ action: hold">>, <<"unknown __guard__ action: replay">>,
                 <<"unknown __guard__ action">>, <<"guardian engine not initialised">>,
                 <<"guardian engine not initialised, try later">>]],
    [?assertEqual({failure, Id}, Reply(Id, Text))
     || Text <- [<<"guardian dispatch threw (firewalled)">>, <<>>, <<"x">>,
                 <<"unknown __guard__ actio">>, <<"error: unknown __guard__ action: hold">>,
                 <<"Guardian engine not initialised">>, <<"guardian engine not initialise">>,
                 undefined, "unknown __guard__ action: hold", 42]],
    ?assertEqual({failure, Id},
                 yuzu_gw_guardian_signal:reply(#{<<"command_id">> => Id, <<"status">> => 'FAILURE'})),
    ?assertEqual({no_copy, Id},
                 yuzu_gw_guardian_signal:reply(#{<<"command_id">> => Id, <<"status">> => 'FAILURE',
                                                 <<"output">> => <<"unknown __guard__ action: hold">>})),
    ?assertEqual(other, Reply(<<"not-ours">>, <<"unknown __guard__ action: hold">>)),
    %% a SUCCESS is never read as a failure, whatever it says
    ?assertEqual(other, yuzu_gw_guardian_signal:reply(
                          #{command_id => Id, status => 'SUCCESS',
                            output => <<"unknown __guard__ action: hold">>})).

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
    %% FLIPPED (#10803): the two literals now live in the custody constants module, which
    %% the signal module reads (its patterns keep the literal, pinned against it by
    %% yuzu_gw_guardian_constants_tests). Nothing else may write them, and nothing else may ask the
    %% constants module for the prefix or the actions.
    ?assertEqual(Allowed(["yuzu_gw_guardian_constants.erl", "yuzu_gw_guardian_signal.erl"]),
                 Allowed([F || F <- Erl, Has(F, <<"<<\"gwg-\"">>)])),
    ?assertEqual(Allowed(["yuzu_gw_guardian_constants.erl", "yuzu_gw_guardian_signal.erl"]),
                 Allowed([F || F <- Erl, Has(F, <<"<<\"replay\">>">>)])),
    ?assertEqual(["yuzu_gw_guardian_signal.erl"],
                 [F || F <- Erl, Has(F, <<"yuzu_gw_guardian_constants:id_prefix(">>)]),
    %% the tick is called from the upstream process only
    ?assertEqual(["yuzu_gw_upstream.erl"],
                 [F || F <- Erl, Has(F, <<"yuzu_gw_guardian_signal:tick(">>)]),
    ?assertEqual(["yuzu_gw_guardian_signal.erl"],
                 [F || F <- Erl, Has(F, <<"yuzu_gw_agent:guardian_signal(">>)]).

%%%===================================================================
%%% CH-15 and sre-8: a decision of the tick never deletes a mark made after it read
%%% (#10803)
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
              asked_rows ->
                  %% the tick's timeout pass has read the asked rows; the re-mark lands after
                  ok = meck:new(yuzu_gw_guardian_store, [passthrough, no_link]),
                  ok = meck:expect(yuzu_gw_guardian_store, asked_rows,
                                   fun() -> R = meck:passthrough([]), Fire(), R end),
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
    _ = signals(),
    %% the timeout pass reads the round after its 60 s, and a give-up marks the agent before the
    %% pass changes the row: the row it read is not the row there is, so the pass changes
    %% nothing (the round stays out and its reservation stays)
    Fired = with_remark_hook(asked_rows, agent(1), ?SEC + 60000,
                             fun() -> tick(?SEC + 60000, ?OPEN, S1) end),
    ?assertEqual(1, Fired),
    ?assertMatch(#{state := asked, gen := 2, unanswered := 0}, owed(agent(1))),
    ?assertEqual(0, unanswered()),
    ?assertEqual([], signals()),
    %% the next tick, which reads the row as it now is, times it out
    _ = tick(?SEC + 61000, ?OPEN, S1),
    ?assertMatch(#{state := owed, unanswered := 1}, owed(agent(1))),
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
%%% The hold cadence (#10803; section 10 row 3)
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
%% is not holding its copy. Now the hold goes on every 60 s, the sixth is
%% delivered, the agent answers it, and the sending stops.
ch19_b_the_hold_goes_on_until_the_agent_answers() ->
    Spy = session(agent(1), 5),
    ok = yuzu_gw_guardian:give_up(agent(1), ttl, 1, #{session => <<"s-sig-agent-1">>,
                                                       peer => <<"p">>, from => upstream}),
    %% the clock starts at the stamp of the marker's own hold: a millisecond between the mark
    %% and a reading taken before it would shift every later time (61 s, not 60 s)
    #{hold_ms := T0} = owed(agent(1)),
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
    %% mark, against the 300 s between the hold TTL and the agent's resend age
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
    {ok, #{hold_acked := false}} = yuzu_gw_guardian_store:ask(agent(1), <<"gwg-test-ask">>, 70 * ?SEC),
    ?assertEqual(skip, yuzu_gw_guardian_store:ack_hold(agent(1), Id2)).
