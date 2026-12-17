%%%-------------------------------------------------------------------
%%% @doc The two commands the gateway sends its own agents about the Guardian reports
%%% it gave up on (plan v2 3.3, 3.11): `hold' and `replay'.
%%%
%%% `hold' says "the gateway could not pass your reports on and returned them: keep your
%%% own copy". `replay' says "the server is reachable again: send your copy". They are
%%% sent through the agent's session process (yuzu_gw_agent:guardian_signal/4), which
%%% writes them to the agent's stream like any command.
%%%
%%% SECURITY (plan 3.11). These are the ONLY two commands the gateway originates. Both
%%% are built here from the closed atom, with no parameter, no payload and no argument
%%% that any request, upstream answer or agent can influence: `command/1' has two
%%% clauses and no other, so a third command is a new function clause that a reviewer
%%% sees, not a value that arrives. They go only to an agent the gateway itself holds a
%%% live session for (the registry's local table), by the agent id the gateway
%%% asserted at registration. The command id is non-empty and gateway-minted, and that
%%% is load-bearing: a reply to a command with an empty id is read as a Guardian event
%%% and forwarded to the server (yuzu_gw_guardian:is_guardian_frame/1), so an old agent
%%% that answers "unknown __guard__ action" would send that answer upstream as an
%%% event. With the id it is dropped in the session (`is_signal_reply/1') and counted.
%%%
%%% == When they are sent (plan v2 3.2, 3.4) ==
%%%
%%% The upstream process calls tick/3 from its one-second Guardian tick, with a
%%% reading of the gate; this module keeps what the process needs between ticks (its
%%% state, memory only) and decides everything else from the owed rows in the hold
%%% table (yuzu_gw_guardian_store), which survive a restart of the process.
%%%
%%% - `hold': an agent whose row is in state `owed' is sent `hold' on the first tick
%%%   that finds it, again every 60 s while it is still `owed', at most five times
%%%   since the row last went to `owed' (the row counts them). The down channel has no
%%%   acknowledgement and drops a command under stream backpressure, so a single send
%%%   is not a promise; five spans the 300 s between the hold TTL and the age at which
%%%   an agent trims its copy. No hold goes to an agent that is sent `replay' first.
%%% - `replay': an `owed' agent past its NotBeforeMs is sent `replay' when the gate is
%%%   open and a reservation fits, oldest first, at most 200 new agents a tick. The gate
%%%   is open when the upstream process is running, the aggregate breaker is closed, an
%%%   upstream call succeeded in the last 30 s and no agent has a failing head (the
%%%   caller reads these; a closed gate sends no replay and changes nothing else). A
%%%   reservation is a full tail of the agent (384 entries, 768 KiB): `held + reserved'
%%%   may not pass half the entry cap and `bytes + reserved' half the byte budget, so
%%%   the agents that replay together cannot fill the hold. A reservation ends when the
%%%   agent has sent no frame for 5 s, or after 45 s, or when its row is gone. The row
%%%   becomes `asked'.
%%% - An answer to a replay is a frame the agent sent that was admitted after the
%%%   replay (note_frame/3: the wake of an entry whose sequence number is above the
%%%   latest one at the time of the replay, so a frame already in flight does not count).
%%%   That is how the row ends as owed: a `asked' row is not counted by the owed
%%%   gauges, and the row is kept, quiet, for the backoff memory of the store (swept
%%%   after 30 minutes untouched). Silence is the other end: 35 s after a replay with no
%%%   frame, the row goes back to `owed' (no backoff) and the replay is sent again, and
%%%   after the third silent replay the row is deleted and counted `signal_unanswered'
%%%   (an agent that does not know the signals, or has nothing to send). A frame that
%%%   is refused at admission, or given up again, puts the row back to `owed' with the
%%%   backoff by the ordinary give-up path, which ends the wait too.
%%%
%%% A process that restarted has lost its knowledge of the replays it sent: the first
%%% tick adopts every `asked' row as a replay sent at the row's own stamp, so a
%%% silent agent is still asked again.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_guardian_signal).

-export([command/1, is_signal_reply/1, signals/0]).
-export([new/0, tick/3, note_frame/3, note_frame/4, reserved/1]).
-export([absent_ms/0, hold_interval_ms/0, hold_max_sends/0, silent_after_ms/0, silent_tries/0,
         replays_per_tick/0, reserve_entries/0, reserve_bytes/0, release_idle_ms/0,
         release_max_ms/0]).

-export_type([signal/0, state/0, gate/0]).

-type signal() :: hold | replay.
%% The gate reading of one tick: `closed' (no replay), or the open gate with the hold's
%% counts and bounds the reservation is measured against.
-type gate() :: closed | #{held := non_neg_integer(), bytes := non_neg_integer(),
                           max := pos_integer(), max_bytes := pos_integer()}.
%% AgentId => {SentMs, SeqMark, FrameMs | undefined, Reserved}: the replay sent at SentMs
%% when the latest sequence number was SeqMark, the monotonic ms of the first frame
%% admitted after it, and whether the agent still holds a reservation.
-type replay() :: {integer(), non_neg_integer(), undefined | integer(), boolean()}.
-record(sig, {
    adopted = false :: boolean(),
    replays = #{} :: #{term() => replay()},
    %% AgentId => {the monotonic ms of its last hold, the holds sent} (memory only: a
    %% restart forgets it and a hold goes out at once; the owed row carries no send count).
    holds = #{} :: #{term() => {integer(), pos_integer()}},
    %% AgentId => the monotonic ms of the first tick, in the current unbroken run of ticks, that
    %% found no session for it (memory only: a restart starts the 120 s again, never ends a row).
    absent = #{} :: #{term() => integer()},
    %% AgentId => the replays it has not answered since it last answered one.
    silent = #{} :: #{term() => pos_integer()}
}).
-opaque state() :: #sig{}.

%% Hold: at most five signals since the row last went to `owed', 60 s apart.
-define(HOLD_INTERVAL_MS, 60000).
-define(HOLD_MAX_SENDS, 5).
%% A row whose agent has had no session for this long, unbroken, is deleted.
-define(ABSENT_MS, 120000).
%% At most this many holds go out in one tick (a burst of newly owed agents is spread).
-define(HOLDS_PER_TICK, 500).
%% A replay with no frame after this long is silent; the third silent replay ends the row.
-define(SILENT_AFTER_MS, 35000).
-define(SILENT_TRIES, 3).
%% New replays in one tick.
-define(REPLAYS_PER_TICK, 200).
%% One replaying agent reserves a full tail: 384 entries (256 rule reports and 128 DEX
%% observations, the agent's copy) and 768 KiB.
-define(RESERVE_ENTRIES, 384).
-define(RESERVE_BYTES, 786432).
%% A reservation ends after this long without a frame, or at most this long after the replay.
-define(RELEASE_IDLE_MS, 5000).
-define(RELEASE_MAX_MS, 45000).

%% The prefix of every command id the gateway mints for a signal. A real command id is
%% never taken for one: the session looks its pending commands up first.
-define(ID_PREFIX, <<"gwg-">>).

%% @doc The two signals, in the order the telemetry labels list them.
-spec signals() -> [signal()].
signals() -> [hold, replay].

%% @doc The CommandRequest for Signal: the reserved `__guard__' plugin, the action
%% named for the signal and a fresh non-empty command id; nothing else.
-spec command(signal()) -> #{command_id := binary(), plugin := binary(), action := binary()}.
command(hold) ->
    #{command_id => new_id(), plugin => <<"__guard__">>, action => <<"hold">>};
command(replay) ->
    #{command_id => new_id(), plugin => <<"__guard__">>, action => <<"replay">>}.

%% @doc Whether a command id is one the gateway minted for a signal: a reply carrying it
%% is the agent's answer to a signal (an old agent's "unknown action") and is dropped.
-spec is_signal_reply(term()) -> boolean().
is_signal_reply(<<"gwg-", _/binary>>) -> true;
is_signal_reply(_)                    -> false.

new_id() ->
    <<?ID_PREFIX/binary, (string:lowercase(binary:encode_hex(crypto:strong_rand_bytes(8))))/binary>>.

%%--------------------------------------------------------------------
%% The tick
%%--------------------------------------------------------------------

%% @doc The state of a process that has sent no signal yet.
-spec new() -> state().
new() -> #sig{}.

%% @doc The settings, for the tests and the docs.
absent_ms()        -> ?ABSENT_MS.
hold_interval_ms() -> ?HOLD_INTERVAL_MS.
hold_max_sends()   -> ?HOLD_MAX_SENDS.
silent_after_ms()  -> ?SILENT_AFTER_MS.
silent_tries()     -> ?SILENT_TRIES.
replays_per_tick() -> ?REPLAYS_PER_TICK.
reserve_entries()  -> ?RESERVE_ENTRIES.
reserve_bytes()    -> ?RESERVE_BYTES.
release_idle_ms()  -> ?RELEASE_IDLE_MS.
release_max_ms()   -> ?RELEASE_MAX_MS.

%% @doc The number of agents holding a reservation (the `replay_reserved' gauge).
-spec reserved(state()) -> non_neg_integer().
reserved(#sig{replays = Replays}) ->
    maps:fold(fun(_A, {_, _, _, true}, N) -> N + 1; (_A, _R, N) -> N end, 0, Replays).

%% @doc A frame of AgentId was admitted to the hold with sequence number Seq. If AgentId
%% has a replay outstanding and the frame was admitted after it, the agent has answered.
%% The hot path of an outage (every wake-up): one lookup in a map that is empty unless a
%% replay is in the air, and no clock read or write for an agent with none.
-spec note_frame(term(), pos_integer(), state()) -> state().
note_frame(AgentId, Seq, #sig{replays = Replays} = Sig) ->
    case maps:is_key(AgentId, Replays) of
        true  -> note_frame(AgentId, Seq, erlang:monotonic_time(millisecond), Sig);
        false -> Sig
    end.

%% @doc note_frame/3 at Now (monotonic ms).
-spec note_frame(term(), pos_integer(), integer(), state()) -> state().
note_frame(AgentId, Seq, Now, #sig{replays = Replays} = Sig) ->
    case maps:find(AgentId, Replays) of
        {ok, {Sent, Mark, Frame, Reserved}} when Seq > Mark ->
            Silent = case Frame of
                         undefined -> maps:remove(AgentId, Sig#sig.silent);
                         _         -> Sig#sig.silent
                     end,
            Sig#sig{replays = Replays#{AgentId := {Sent, Mark, Now, Reserved}}, silent = Silent};
        _ ->
            Sig
    end.

%% @doc One tick at Now (monotonic ms): finish what the replays in the air have come to,
%% send the replays the gate and the reservation allow, then the holds; report the
%% reservations. Never blocks: every send is a cast to the agent's session process.
-spec tick(integer(), gate(), state()) -> state().
tick(Now, Gate, Sig0) ->
    Sig1 = adopt(Sig0),
    Sig2 = settle(Now, Sig1),
    %% Whatever a count says, the rows decide: no shortcut for "nothing owed".
    Sig3 = hold(Now, replay(Now, Gate, Sig2)),
    telemetry:execute([yuzu, gw, guardian, replay_reserved], #{agents => reserved(Sig3)}, #{}),
    Sig3.

%% A process that restarted adopts the rows that were replayed before: each as a replay
%% sent at the row's own stamp, holding no reservation, answered only by a frame admitted
%% from now on.
adopt(#sig{adopted = true} = Sig) ->
    Sig;
adopt(#sig{replays = Replays} = Sig) ->
    Mark = yuzu_gw_guardian_store:last_seq(),
    Adopted = maps:from_list([{A, {Sent, Mark, undefined, false}}
                              || {A, Sent} <- yuzu_gw_guardian_store:replayed_rows()]),
    Sig#sig{adopted = true, replays = maps:merge(Adopted, Replays)}.

%% What each replay in the air has come to, by its row: gone or back to `owed' ends the
%% wait (and the reservation); a `asked' row is released from its reservation when
%% the agent is quiet, ends as answered when it has sent a frame and is released, and as
%% silent when 35 s pass with none.
settle(Now, #sig{replays = Replays} = Sig) ->
    maps:fold(fun(Agent, Replay, Acc) -> settle_one(Now, Agent, Replay, Acc) end,
              Sig, Replays).

settle_one(Now, Agent, {Sent, _Mark, Frame, Reserved} = Replay, #sig{replays = Replays} = Sig) ->
    case yuzu_gw_guardian_store:owed(Agent) of
        #{state := asked} = Row ->
            Reserved1 = Reserved andalso not released(Now, Sent, Frame),
            if
                Frame =:= undefined, Now - Sent >= ?SILENT_AFTER_MS ->
                    silent(Now, Agent, Row, Sig#sig{replays = maps:remove(Agent, Replays)});
                Frame =/= undefined, not Reserved1 ->
                    Sig#sig{replays = maps:remove(Agent, Replays)};
                Reserved1 =:= Reserved ->
                    Sig;
                true ->
                    Sig#sig{replays = Replays#{Agent := setelement(4, Replay, Reserved1)}}
            end;
        _GoneOrOwed ->
            Sig#sig{replays = maps:remove(Agent, Replays)}
    end.

%% A reservation is released when the agent has sent no frame for 5 s since the replay or
%% since its last frame, or 45 s after the replay.
released(Now, Sent, Frame) ->
    Last = case Frame of undefined -> Sent; _ -> max(Sent, Frame) end,
    Now - Last >= ?RELEASE_IDLE_MS orelse Now - Sent >= ?RELEASE_MAX_MS.

%% The agent did not answer its replay: the third such replay ends the row, if it is still
%% the row that was read (a give-up since then made a new episode of it, which the end of
%% the old one must not take with it); before that the row goes back to `owed' with its
%% backoff untouched and is asked again.
silent(Now, Agent, Row, #sig{silent = Silent} = Sig) ->
    N = maps:get(Agent, Silent, 0) + 1,
    case N >= ?SILENT_TRIES of
        true ->
            case yuzu_gw_guardian_store:delete_owed(Row) of
                true ->
                    telemetry:execute([yuzu, gw, guardian, signal_unanswered], #{count => 1}, #{}),
                    yuzu_gw_safe_call:warn_limited(guardian_signal_unanswered,
                        "Agent ~s did not answer ~b replays of its guardian reports; not asking again "
                        "(it does not keep its own copy of them, or has none to send)",
                        [yuzu_gw_env:log_text(Agent), ?SILENT_TRIES]);
                false ->
                    ok
            end,
            Sig#sig{silent = maps:remove(Agent, Silent)};
        false ->
            _ = yuzu_gw_guardian_store:unreplay(Agent, Now),
            Sig#sig{silent = Silent#{Agent => N}}
    end.

%% New replays: the agents that are owed and ready, oldest first, as many as the gate, the
%% reservation and the per-tick limit allow. The owed rows are read only when one can go.
replay(_Now, closed, Sig) ->
    Sig;
replay(Now, #{held := Held, bytes := Bytes, max := Max, max_bytes := MaxBytes},
       #sig{} = Sig) ->
    Reserved = reserved(Sig),
    ByEntries = (Max div 2 - Held) div ?RESERVE_ENTRIES - Reserved,
    ByBytes = (MaxBytes div 2 - Bytes) div ?RESERVE_BYTES - Reserved,
    case min(?REPLAYS_PER_TICK, min(ByEntries, ByBytes)) of
        Room when Room >= 1 ->
            lists:foldl(fun(Agent, Acc) -> replay_one(Now, Agent, Acc) end, Sig,
                        yuzu_gw_guardian_store:owed_ready(Now, Room));
        _NoRoom ->
            Sig
    end.

replay_one(Now, Agent, #sig{replays = Replays, silent = Silent} = Sig) ->
    %% Whether the agent has a session is asked BEFORE the row moves: a miss changes nothing
    %% here (the hold phase of the tick keeps the absence clock and decides the row's end).
    case yuzu_gw_registry:lookup_local_session(Agent) of
        {ok, _Session} ->
            case yuzu_gw_guardian_store:set_replayed(Agent, Now) of
                {ok, #{session := RowSession}} ->
                    Mark = yuzu_gw_guardian_store:last_seq(),
                    case yuzu_gw_agent:guardian_signal(Agent, replay, maps:is_key(Agent, Silent),
                                                       RowSession) of
                        ok ->
                            Sig#sig{replays = Replays#{Agent => {Now, Mark, undefined, true}},
                                    holds = maps:remove(Agent, Sig#sig.holds),
                                    absent = maps:remove(Agent, Sig#sig.absent)};
                        {error, no_session} ->
                            %% The session went between the two reads: the replay did not go,
                            %% so it is not a round (the row is as it was but for the stamp).
                            _ = yuzu_gw_guardian_store:unreplay(Agent, Now),
                            Sig
                    end;
                _GoneOrMoved ->
                    Sig
            end;
        _NoSession ->
            Sig
    end.

%% Holds: each owed agent that has been sent fewer than five and none in the last 60 s,
%% at most 500 in a tick. The map keeps only the agents still owed. An agent whose session is
%% missing is not sent a hold and its row is kept: the absence clock starts (or goes on), and
%% a row whose agent has been without a session for 120 s, unbroken, is deleted if it is
%% still the row this tick read (plan v3 2.2 row 15).
hold(Now, #sig{holds = Holds, absent = Absent} = Sig) ->
    Rows = yuzu_gw_guardian_store:owed_rows(),
    Agents = [A || {A, _} <- Rows],
    Kept = maps:with(Agents, Holds),
    Due = [{A, Row, Sent} || {A, Row} <- Rows,
                             {true, Sent} <- [hold_due(maps:find(A, Kept), Now)]],
    lists:foldl(fun({Agent, Row, Sent}, #sig{holds = H, absent = Ab} = Acc) ->
                        case yuzu_gw_agent:guardian_signal(Agent, hold, Sent > 0,
                                                           maps:get(session, Row)) of
                            ok ->
                                Acc#sig{holds = H#{Agent => {Now, Sent + 1}},
                                        absent = maps:remove(Agent, Ab)};
                            {error, no_session} ->
                                absent(Now, Agent, Row, Acc)
                        end
                end, Sig#sig{holds = Kept, absent = maps:with(Agents, Absent)},
                lists:sublist(Due, ?HOLDS_PER_TICK)).

absent(Now, Agent, Row, #sig{absent = Absent} = Sig) ->
    First = maps:get(Agent, Absent, Now),
    case Now - First >= ?ABSENT_MS of
        true ->
            case yuzu_gw_guardian_store:delete_owed(Row) of
                true  -> telemetry:execute([yuzu, gw, guardian, owed_dropped], #{count => 1},
                                           #{reason => absent});
                false -> ok
            end,
            Sig#sig{absent = maps:remove(Agent, Absent)};
        false ->
            Sig#sig{absent = Absent#{Agent => First}}
    end.

hold_due(error, _Now)                                       -> {true, 0};
hold_due({ok, {At, Sent}}, Now) when Sent < ?HOLD_MAX_SENDS,
                                     Now - At >= ?HOLD_INTERVAL_MS -> {true, Sent};
hold_due({ok, _}, _Now)                                     -> false.
