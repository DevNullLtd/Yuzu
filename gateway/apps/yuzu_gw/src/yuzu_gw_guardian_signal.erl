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
%%% - `hold': the call that makes an agent's row (or returns it to `owed') sends the first
%%%   hold (first_hold/1), a session that starts streaming with the row unanswered sends it
%%%   (hold_on_entry/2), and the tick sends a new one every 60 s while the agent has not
%%%   answered `held' to the row's current hold, with no limit on the count, 500 a tick at
%%%   most. Every send has a new id, set on the row first; only `held' with that id ends
%%%   the repeats (plan v3 2.2 rows 1, 2, 4, 14). The down channel drops a command under
%%%   stream backpressure, so a single send is not a promise. A row that is `asked' is
%%%   not `owed' and is sent no hold.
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

-export([command/1, command/2, new_id/0, is_signal_reply/1, reply/1, signals/0]).
-export([first_hold/1, hold_on_entry/2]).
-export([new/0, tick/3, note_frame/3, note_frame/4, reserved/1]).
-export([absent_ms/0, hold_interval_ms/0, silent_after_ms/0, silent_tries/0,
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
    %% AgentId => the monotonic ms of the first tick, in the current unbroken run of ticks, that
    %% found no session for it (memory only: a restart starts the 120 s again, never ends a row).
    absent = #{} :: #{term() => integer()},
    %% AgentId => the replays it has not answered since it last answered one.
    silent = #{} :: #{term() => pos_integer()}
}).
-opaque state() :: #sig{}.

%% Hold: sent again this long after the last one while the agent has not answered `held'.
-define(HOLD_INTERVAL_MS, 60000).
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
command(Signal) ->
    command(Signal, new_id()).

%% @doc command/1 for an id the writer of the owed row minted before it stored it (so the
%% reply to it names a row): it must be a gateway id (`gwg-' prefix), or it does not match.
-spec command(signal(), binary()) -> #{command_id := binary(), plugin := binary(), action := binary()}.
command(hold, <<"gwg-", _/binary>> = Id) ->
    #{command_id => Id, plugin => <<"__guard__">>, action => <<"hold">>};
command(replay, <<"gwg-", _/binary>> = Id) ->
    #{command_id => Id, plugin => <<"__guard__">>, action => <<"replay">>}.

%% @doc The reply of an agent to a signal, read from the CommandResponse the session got:
%% `{held, Id}' for exactly a SUCCESS whose output is the word `held' and whose command id is
%% a gateway id; anything else (a failure, a success with another word, an id that is not
%% ours) is `other'. The map may carry atom or binary keys.
-spec reply(term()) -> {held, binary()} | other.
reply(Frame) when is_map(Frame) ->
    Id = field(command_id, Frame),
    case {field(status, Frame), field(output, Frame), is_signal_reply(Id)} of
        {'SUCCESS', <<"held">>, true} -> {held, Id};
        _                             -> other
    end;
reply(_) ->
    other.

field(Key, Frame) ->
    maps:get(atom_to_binary(Key, utf8), Frame, maps:get(Key, Frame, undefined)).

%% @doc Whether a command id is one the gateway minted for a signal: a reply carrying it
%% is the agent's answer to a signal (an old agent's "unknown action") and is dropped.
-spec is_signal_reply(term()) -> boolean().
is_signal_reply(<<"gwg-", _/binary>>) -> true;
is_signal_reply(_)                    -> false.

%% @doc A fresh gateway id for a signal: `gwg-' and 16 lower-case hex digits.
-spec new_id() -> binary().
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
                    case yuzu_gw_agent:guardian_signal(Agent, replay, new_id(),
                                                       maps:is_key(Agent, Silent), RowSession) of
                        ok ->
                            Sig#sig{replays = Replays#{Agent => {Now, Mark, undefined, true}},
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

%% Holds (plan v3 2.2 row 2, 4.1): every `owed' row whose agent has not answered `held' to its
%% current hold, and whose last hold is 60 s old (or that has never been sent one), is sent a new
%% hold with a new id, with no limit on how often, at most 500 in a tick: the ones never sent a
%% hold first, then the longest waiting. The first hold of a row is normally sent by whoever
%% made the row (first_hold/1), so those rows are only renewals; a row made without one (a test,
%% a lost cast) is served here. An agent whose session is missing is sent nothing and its row
%% is kept: the absence clock starts (or goes on), and a row whose agent has been without a
%% session for 120 s, unbroken, is deleted if it is still the row this tick read (row 15). The
%% id goes on the row first, by a swap of exactly the row read, so the reply to it finds it;
%% a lost swap sends nothing (the row changed, and its writer sends what it needs to).
hold(Now, #sig{absent = Absent} = Sig) ->
    Rows = yuzu_gw_guardian_store:owed_rows(),
    Due = [Row || {_A, #{hold_acked := false} = Row} <- Rows, hold_due(Row, Now)],
    Ordered = lists:sort(fun(#{hold_ms := A}, #{hold_ms := B}) -> hold_order(A) =< hold_order(B) end,
                         Due),
    lists:foldl(fun(Row, Acc) -> hold_one(Now, Row, Acc) end,
                Sig#sig{absent = maps:with([A || {A, _} <- Rows], Absent)},
                lists:sublist(Ordered, ?HOLDS_PER_TICK)).

%% Never sent first, then by the time of the last send.
hold_order(undefined) -> -1 bsl 62;
hold_order(Ms)        -> Ms.

hold_due(#{hold_ms := undefined}, _Now)      -> true;
hold_due(#{hold_ms := At}, Now)              -> Now - At >= ?HOLD_INTERVAL_MS.

hold_one(Now, #{agent := Agent, session := RowSession, hold_ms := Last} = Row, #sig{absent = Ab} = Sig) ->
    case yuzu_gw_registry:lookup_local_session(Agent) of
        {ok, _Session} ->
            Id = new_id(),
            case yuzu_gw_guardian_store:stamp_hold(Row, Id, Now) of
                {ok, _} ->
                    _ = yuzu_gw_agent:guardian_signal(Agent, hold, Id, Last =/= undefined, RowSession),
                    Sig#sig{absent = maps:remove(Agent, Ab)};
                stale ->
                    Sig
            end;
        _NoSession ->
            absent(Now, Agent, Row, Sig)
    end.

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

%% @doc The first hold of a row the caller has just written (yuzu_gw_guardian, which made it
%% or returned it to `owed' with a hold id on it): sent now, in the caller's call, so no first
%% hold waits behind a renewal at any fleet size (plan v3 row 1). A cast to no session or to a
%% session that is not streaming sends nothing; the session sends the hold when it starts
%% streaming (hold_on_entry/2) and the tick renews it.
-spec first_hold(yuzu_gw_guardian_store:owed_row()) -> ok.
first_hold(#{agent := Agent, session := RowSession, hold_id := Id}) when is_binary(Id) ->
    _ = yuzu_gw_agent:guardian_signal(Agent, hold, Id, false, RowSession),
    ok.

%% @doc The session SessionId of AgentId has just started streaming: if the agent's row is
%% `owed' and the agent has not answered `held', its hold goes now (plan v3 row 14; a restarted
%% owner is the same session and reads the same row). The new id goes on the row first. Returns
%% the command to write to the stream and whether it repeats an earlier hold, or `none'.
-spec hold_on_entry(term(), term()) -> {send, map(), boolean()} | none.
hold_on_entry(AgentId, SessionId) ->
    case yuzu_gw_guardian_store:owed(AgentId) of
        #{state := owed, hold_acked := false, session := RowSession, hold_ms := Last} = Row
          when RowSession =:= undefined; SessionId =:= undefined; RowSession =:= SessionId ->
            Id = new_id(),
            case yuzu_gw_guardian_store:stamp_hold(Row, Id, erlang:monotonic_time(millisecond)) of
                {ok, _} -> {send, command(hold, Id), Last =/= undefined};
                stale   -> none
            end;
        _NoRowOrNothingOwed ->
            none
    end.
