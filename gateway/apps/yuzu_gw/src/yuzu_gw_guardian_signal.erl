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
%%% that any request, upstream answer or agent can influence: `command/2' has two
%%% clauses and no other, so a third command is a new function clause that a reviewer
%%% sees, not a value that arrives. They go only to an agent the gateway itself holds a
%%% live session for (the registry's local table), by the agent id the gateway
%%% asserted at registration. The command id is non-empty and gateway-minted, and that
%%% is load-bearing: a reply to a command with an empty id is read as a Guardian event
%%% and forwarded to the server (yuzu_gw_guardian:is_guardian_frame/1), so an old agent
%%% that answers "unknown __guard__ action" would send that answer upstream as an
%%% event. With the id it is read in the session (`is_signal_reply/1'), applied to the row when
%%% it answers the row's current signal, counted dropped when it changes nothing, and never
%%% forwarded upstream.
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
%%%   A row whose agent has no session (any `owed' row, acknowledged or not, and any `no_custody'
%%%   row) is sent nothing, takes none of the hold or replay places of an agent that has one, and
%%%   is deleted after 120 s without a session, unbroken (R2); a row of a live session never is.
%%% - `replay': an `owed' agent past its NotBeforeMs is asked to replay (the row becomes
%%%   `asked', with the ask's own id, which is on the signal) when the gate is open and a
%%%   full tail fits, oldest first, at most 200 new agents a tick (the candidates are every ready
%%%   row, walked until the room is spent: a row that cannot be asked takes no place). The gate is open when the
%%%   upstream process is running, the aggregate breaker is closed (or half_open with a Guardian
%%%   forward delivered in the last 30 s), an upstream call succeeded in the last 30 s (a
%%%   heartbeat flush included) and no failure is shared by the node, that is, no failing head
%%%   is neither delivered around by another agent nor the only failing agent (the caller reads
%%%   these, plan v3 3.1; a closed gate sends no replay and changes nothing else). When only
%%%   the last condition fails the gate is a probe: one replay, and no other within 30 s of it
%%%   (`probe => true'). A tail is 384 entries, 768 KiB.
%%%   Room is the node's (`held + (asked + 1) tails' within half the entry cap and half the
%%%   byte budget, `asked' being the count of rows in that state: the reservation) and the
%%%   agent's (its own held entries and bytes plus a tail within its own bounds). An agent
%%%   whose own frames are still draining waits.
%%% - The answer to a replay is the agent's reply `done' with the ask's id, read by the
%%%   session (yuzu_gw_agent) and applied to the row (yuzu_gw_guardian_store:done/4), not a
%%%   later frame. `busy' returns the row to `owed' 30 s on; a failure reply ends all asking
%%%   (`no_custody'), but only one that names the row's current hold or ask id, for the row of
%%%   the replying session, and says by its text that the agent does not know the action or has
%%%   no engine; any other failure changes nothing. A replay with no reply for 60 s (and no
%%%   frame of the agent admitted in that time), or 180 s at most, is timed out by this tick: the row goes back to `owed'
%%%   with `Unanswered + 1' and a backoff of at most five minutes, a hold is sent, and the row
%%%   is NEVER deleted for silence. A restarted process loses nothing: the rows are in the
%%%   table, and the timeout runs from the row's own AskMs.
%%%
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_guardian_signal).

-export([command/1, command/2, new_id/0, is_signal_reply/1, reply/1, signals/0]).
-export([first_hold/1, hold_on_entry/2]).
-export([new/0, tick/3, note_frame/3, note_frame/4, reserved/1]).
-export([gate_reasons/0]).
-export([absent_ms/0, hold_interval_ms/0, ask_timeout_ms/0, ask_max_ms/0,
         replays_per_tick/0, reserve_entries/0, reserve_bytes/0]).

-export_type([signal/0, state/0, gate/0, gate_reason/0]).

-type signal() :: hold | replay.
%% The gate reading of one tick: `closed' (no replay), or the open gate with the hold's
%% counts and bounds the reservation is measured against.
%% With `probe => true' only one replay may go, and not within 30 s of the last one (plan v3 3.1
%% condition 5: the gate is shut only by a failure the node shares).
-type gate() :: closed | #{held := non_neg_integer(), bytes := non_neg_integer(),
                           max := pos_integer(), max_bytes := pos_integer(),
                           probe => true}.
%% Why the gate reads as it does (plan v3 3.1, sre-1), in precedence order: a stopping process, then
%% the breaker, no recent upstream success, no hold table, a failure the node shares (the gate is
%% open for one probe replay only) and `open'. The closed label set of the gate gauge.
-type gate_reason() :: open | stopping | breaker | no_recent_success | shared_failure | no_table.
-record(sig, {
    %% AgentId => the monotonic ms of the last frame of the agent admitted since its row was
    %% asked (tick memory: only agents with an `asked' row are in it, and a restart loses it,
    %% which only makes a timeout come from AskMs).
    frames = #{} :: #{term() => integer()},
    %% AgentId => the monotonic ms of the first tick, in the current unbroken run of ticks, that
    %% found no session for it (memory only: a restart starts the 120 s again, never ends a row).
    absent = #{} :: #{term() => integer()},
    %% The monotonic ms of the last probe replay (a replay sent on a `probe' gate), or `undefined'.
    %% Memory only: a restart may send one probe a little early, which costs one tail.
    probe_ms = undefined :: undefined | integer()
}).
-opaque state() :: #sig{}.

%% Hold: sent again this long after the last one while the agent has not answered `held'.
-define(HOLD_INTERVAL_MS, 60000).
%% A row whose agent has had no session for this long, unbroken, is deleted.
-define(ABSENT_MS, 120000).
%% At most this many holds go out in one tick (a burst of newly owed agents is spread).
-define(HOLDS_PER_TICK, 500).
%% A replay with no reply and no admitted frame of the agent for this long is timed out; one
%% with no reply at all after the longer bound is, whatever frames came.
-define(ASK_TIMEOUT_MS, 60000).
-define(ASK_MAX_MS, 180000).
%% A probe replay (a gate shut only by a shared failure) goes at most this often.
-define(PROBE_INTERVAL_MS, 30000).
%% New replays in one tick.
-define(REPLAYS_PER_TICK, 200).
%% One replaying agent reserves a full tail: 384 entries (256 rule reports and 128 DEX
%% observations, the agent's copy) and 768 KiB.
-define(RESERVE_ENTRIES, yuzu_gw_guardian_constants:tail_entries()).
-define(RESERVE_BYTES, yuzu_gw_guardian_constants:tail_bytes()).

%% The prefix of every command id the gateway mints for a signal. A real command id is
%% never taken for one: the session looks its pending commands up first.
-define(ID_PREFIX, yuzu_gw_guardian_constants:id_prefix()).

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

%% @doc The reply of an agent to a signal, read from the CommandResponse the session got
%% (plan v3 9): `{held | done | busy, Id}' for exactly a SUCCESS whose output is that word and
%% whose command id is a gateway id; `{no_copy, Id}' for a FAILURE with a gateway id whose output
%% STARTS with one of the two texts that say the agent keeps no copy (an agent that does not
%% know the signal or has no engine: yuzu_gw_guardian_constants:no_copy_failure_prefixes/0);
%% `{failure, Id}' for any other FAILURE with a gateway id (a passing fault: it proves nothing,
%% and the session changes no row for it); anything else (a success with another word, any
%% other status, an id that is not ours) is `other', counted and ignored. The map may carry
%% atom or binary keys.
-spec reply(term()) -> {held | done | busy | no_copy | failure, binary()} | other.
reply(Frame) when is_map(Frame) ->
    Id = field(command_id, Frame),
    case {field(status, Frame), field(output, Frame), is_signal_reply(Id)} of
        {'SUCCESS', <<"held">>, true} -> {held, Id};
        {'SUCCESS', <<"done">>, true} -> {done, Id};
        {'SUCCESS', <<"busy">>, true} -> {busy, Id};
        {'FAILURE', Output, true}     -> {failure_kind(Output), Id};
        _                             -> other
    end;
reply(_) ->
    other.

failure_kind(Output) when is_binary(Output) ->
    case lists:any(fun(Prefix) -> binary:longest_common_prefix([Output, Prefix]) =:= byte_size(Prefix) end,
                   yuzu_gw_guardian_constants:no_copy_failure_prefixes()) of
        true  -> no_copy;
        false -> failure
    end;
failure_kind(_Output) ->
    failure.

field(Key, Frame) ->
    maps:get(atom_to_binary(Key, utf8), Frame, maps:get(Key, Frame, undefined)).

%% @doc Whether a command id is one the gateway minted for a signal: a reply carrying it
%% is the agent's answer to a signal (held, done, busy, or a failure such as an old agent's
%% "unknown action"), read in the session and never forwarded to the server.
-spec is_signal_reply(term()) -> boolean().
is_signal_reply(<<"gwg-", _/binary>>) -> true;
is_signal_reply(_)                    -> false.

%% @doc A fresh gateway id for a signal: `gwg-' and 16 lower-case hex digits.
-spec new_id() -> binary().
new_id() ->
    <<(?ID_PREFIX)/binary, (string:lowercase(binary:encode_hex(crypto:strong_rand_bytes(8))))/binary>>.

%%--------------------------------------------------------------------
%% The tick
%%--------------------------------------------------------------------

%% @doc The state of a process that has sent no signal yet.
-spec new() -> state().
new() -> #sig{}.

%% @doc The reasons the replay gate reads as it does, as the closed label set of its gauge.
-spec gate_reasons() -> [gate_reason()].
gate_reasons() -> [open, stopping, breaker, no_recent_success, shared_failure, no_table].

%% @doc The settings, for the tests and the docs.
absent_ms()        -> ?ABSENT_MS.
hold_interval_ms() -> ?HOLD_INTERVAL_MS.
ask_timeout_ms()   -> ?ASK_TIMEOUT_MS.
ask_max_ms()       -> ?ASK_MAX_MS.
replays_per_tick() -> ?REPLAYS_PER_TICK.
reserve_entries()  -> ?RESERVE_ENTRIES.
reserve_bytes()    -> ?RESERVE_BYTES.

%% @doc The number of agents holding a reservation (the `replay_reserved' gauge): the rows
%% in state `asked', counted from the table, so a restart, a late give-up or a lost message
%% cannot make it drift (plan v3 sre-8, UP-22). The state argument is for the callers that
%% hold one.
-spec reserved(state()) -> non_neg_integer().
reserved(#sig{}) ->
    yuzu_gw_guardian_store:asked_count().

%% @doc A frame of AgentId was admitted to the hold with sequence number Seq: the time is
%% kept for an agent whose replay is out, so a replay is given longer while the agent is
%% still sending. It answers nothing (the answer is the `done' reply). The hot path of an
%% outage (every wake-up): one lookup in a map that holds only the agents asked, and no
%% clock read for any other.
-spec note_frame(term(), pos_integer(), state()) -> state().
note_frame(AgentId, Seq, #sig{frames = Frames} = Sig) ->
    case maps:is_key(AgentId, Frames) of
        true  -> note_frame(AgentId, Seq, erlang:monotonic_time(millisecond), Sig);
        false -> Sig
    end.

%% @doc note_frame/3 at Now (monotonic ms): the admission time of a frame the caller found
%% later (the recovery after a counter repair indexes a row no wake-up named, COD-R3-04). An
%% agent's stamp never moves backwards: a frame older than the one already seen changes nothing.
-spec note_frame(term(), pos_integer(), integer(), state()) -> state().
note_frame(AgentId, _Seq, Now, #sig{frames = Frames} = Sig) ->
    case Frames of
        #{AgentId := Seen} -> Sig#sig{frames = Frames#{AgentId := max(Seen, Now)}};
        _                  -> Sig
    end.

%% @doc One tick at Now (monotonic ms): time out the replays that got no answer, send the
%% replays the gate and the room allow, then the holds; report the reservations. Never
%% blocks: every send is a cast to the agent's session process.
-spec tick(integer(), gate(), state()) -> state().
tick(Now, Gate, Sig0) ->
    Sig1 = timeouts(Now, Sig0),
    %% Whatever a count says, the rows decide: no shortcut for "nothing owed".
    Sig2 = hold(Now, replay(Now, Gate, Sig1)),
    telemetry:execute([yuzu, gw, guardian, replay_reserved], #{agents => reserved(Sig2)}, #{}),
    Sig2.

%% The replays in the air (the `asked' rows): one with no reply 60 s after its ask and no
%% frame of the agent admitted in the last 60 s, or 180 s after it whatever came, goes back
%% to `owed' (Unanswered + 1, backoff) and its agent is sent a hold: it may have unfrozen.
%% The row is changed only if it is still the row read. The frame memory is cut to the
%% agents that still have a row asked.
timeouts(Now, #sig{frames = Frames} = Sig) ->
    Asked = yuzu_gw_guardian_store:asked_rows(),
    Sig1 = Sig#sig{frames = maps:with([A || {A, _} <- Asked], Frames)},
    lists:foldl(fun({Agent, Row}, Acc) -> timeout_one(Now, Agent, Row, Acc) end, Sig1, Asked).

timeout_one(Now, Agent, #{ask_ms := AskMs, session := RowSession} = Row,
            #sig{frames = Frames} = Sig) ->
    Last = max(AskMs, maps:get(Agent, Frames, AskMs)),
    case Now - AskMs >= ?ASK_MAX_MS orelse Now - Last >= ?ASK_TIMEOUT_MS of
        true ->
            HoldId = new_id(),
            case yuzu_gw_guardian_store:ask_timeout(Row, Now, HoldId) of
                {ok, _} ->
                    telemetry:execute([yuzu, gw, guardian, signal_unanswered], #{count => 1}, #{}),
                    yuzu_gw_safe_call:warn_limited(guardian_signal_unanswered,
                        "Agent ~s gave no answer to a replay of its guardian reports within ~b s; "
                        "it will be asked again",
                        [yuzu_gw_env:log_text(Agent), ?ASK_TIMEOUT_MS div 1000]),
                    _ = yuzu_gw_agent:guardian_signal(Agent, hold, HoldId, true, RowSession),
                    Sig#sig{frames = maps:remove(Agent, Sig#sig.frames)};
                stale ->
                    Sig
            end;
        false ->
            Sig
    end.

%% New replays: the agents that are owed and ready, oldest first, as many as the gate, the
%% room and the per-tick limit allow. The owed rows are read only when one can go. EVERY ready
%% row is a candidate, read before any filter and walked until the room is spent: a row whose
%% agent has no session, no room of its own or no room at its peer is skipped without using up
%% a place, so the agents behind it are asked within the tick, however many such rows are older
%% (plan v3 R2: a window cut at 200 before these tests let 200 rows nobody could ask hold the
%% window shut for every other agent). The cost is one registry read per ready row per tick, and
%% a few table reads more for the rows with a session, never a signal.
replay(_Now, closed, Sig) ->
    Sig;
replay(Now, #{held := Held, bytes := Bytes, max := Max, max_bytes := MaxBytes} = Gate,
       #sig{probe_ms = Probed} = Sig) ->
    Asked = yuzu_gw_guardian_store:asked_count(),
    ByEntries = (Max div 2 - Held) div ?RESERVE_ENTRIES - Asked,
    ByBytes = (MaxBytes div 2 - Bytes) div ?RESERVE_BYTES - Asked,
    %% A probe gate sends at most one replay, and none within 30 s of the last probe.
    Cap = case Gate of
              #{probe := true} when Probed =/= undefined, Now - Probed < ?PROBE_INTERVAL_MS -> 0;
              #{probe := true} -> 1;
              _                -> ?REPLAYS_PER_TICK
          end,
    case min(Cap, min(ByEntries, ByBytes)) of
        Room when Room >= 1 ->
            Limits = yuzu_gw_guardian_store:limits(),
            %% The peer is the third level of the room (plan v3 section 5): its limits and the
            %% tails its asked rows already reserve, counted once and raised as each ask is made.
            PeerCtx0 = peer_context(),
            {Left, Sig1} = replay_each(yuzu_gw_guardian_store:owed_ready(Now, infinity), Room,
                                       Now, Limits, PeerCtx0, Sig),
            %% The probe clock starts only with a replay that went: a probe that found no room or no
            %% session starts none.
            case Gate of
                #{probe := true} when Left < Room -> Sig1#sig{probe_ms = Now};
                _                                 -> Sig1
            end;
        _NoRoom ->
            Sig
    end.

%% Walk the candidates until Left asks are made; a candidate that cannot be asked costs nothing.
replay_each(_Agents, 0, _Now, _Limits, _Ctx, Sig) ->
    {0, Sig};
replay_each([], Left, _Now, _Limits, _Ctx, Sig) ->
    {Left, Sig};
replay_each([Agent | Rest], Left, Now, Limits, Ctx, Sig) ->
    case replay_one(Now, Agent, Limits, Ctx, Sig) of
        {asked, Sig1, Ctx1} -> replay_each(Rest, Left - 1, Now, Limits, Ctx1, Sig1);
        {not_asked, Sig1}   -> replay_each(Rest, Left, Now, Limits, Ctx, Sig1)
    end.

replay_one(Now, Agent, Limits, PeerCtx, #sig{frames = Frames} = Sig) ->
    %% Whether the agent has a session is asked BEFORE the row moves: a miss changes nothing
    %% here (the hold phase of the tick keeps the absence clock and decides the row's end).
    %% (the cheap test first: a row with no session is the commonest candidate that cannot go)
    PeerKey = case yuzu_gw_registry:lookup_local_session(Agent) of
                  {ok, _} -> peer_key_of(Agent);
                  _       -> no_session
              end,
    case PeerKey =/= no_session andalso agent_has_room(Agent, Limits)
         andalso peer_has_room(PeerKey, PeerCtx) of
        true ->
            Id = new_id(),
            case yuzu_gw_guardian_store:ask(Agent, Id, Now) of
                {ok, #{session := RowSession, unanswered := Unanswered}} ->
                    case yuzu_gw_agent:guardian_signal(Agent, replay, Id, Unanswered > 0,
                                                       RowSession) of
                        ok ->
                            {asked, Sig#sig{frames = Frames#{Agent => Now},
                                            absent = maps:remove(Agent, Sig#sig.absent)},
                             peer_asked(PeerKey, PeerCtx)};
                        {error, no_session} ->
                            %% The session went between the two reads: the replay did not go,
                            %% so it is not a round (the row is as it was but for the stamp).
                            _ = yuzu_gw_guardian_store:release_ask(Agent, Id, undefined),
                            {not_asked, Sig}
                    end;
                _GoneOrMoved ->
                    {not_asked, Sig}
            end;
        false ->
            %% no session, or no room of the agent's or its peer's: nothing changes
            {not_asked, Sig}
    end.

%% The peer level of the replay room (plan v3 section 5): `off' (no peer bound) or the peer's
%% limits with the count of asked rows per peer bucket. An agent whose peer has no bucket (an
%% unknown address) has no peer room to check.
peer_context() ->
    case yuzu_gw_guardian_store:peer_limits() of
        off ->
            off;
        Limits ->
            Counts = lists:foldl(
                       fun({_Agent, #{peer := Peer}}, Acc) ->
                               case yuzu_gw_guardian_store:peer_key(Peer) of
                                   none -> Acc;
                                   Key  -> maps:update_with(Key, fun(N) -> N + 1 end, 1, Acc)
                               end;
                          (_, Acc) -> Acc
                       end, #{}, yuzu_gw_guardian_store:asked_rows()),
            {Limits, Counts}
    end.

%% The bucket of the agent's owed row (the peer the row was made for).
peer_key_of(Agent) ->
    case yuzu_gw_guardian_store:owed(Agent) of
        #{peer := Peer} -> yuzu_gw_guardian_store:peer_key(Peer);
        _               -> none
    end.

%% Whether the peer's held frames and the tails its asked rows reserve, plus one more tail, fit
%% in its share. Held entries are read live: an agent of the peer still draining lowers the room.
peer_has_room(_Key, off) ->
    true;
peer_has_room(none, _Ctx) ->
    true;
peer_has_room(Key, {#{entries := Entries, bytes := Bytes}, Counts}) ->
    Tails = maps:get(Key, Counts, 0) + 1,
    yuzu_gw_guardian_store:peer_count(Key) + Tails * ?RESERVE_ENTRIES =< Entries
        andalso yuzu_gw_guardian_store:peer_bytes(Key) + Tails * ?RESERVE_BYTES =< Bytes.

peer_asked(_Key, off)  -> off;
peer_asked(none, Ctx)  -> Ctx;
peer_asked(Key, {Limits, Counts}) ->
    {Limits, maps:update_with(Key, fun(N) -> N + 1 end, 1, Counts)}.

%% The agent's own bounds (plan v3 3.2): a full tail on top of what it already holds fits in
%% its entry cap and in its byte share. An agent still draining its own frames waits a tick.
agent_has_room(Agent, #{max_per_agent := MaxPerAgent, max_bytes := MaxBytes}) ->
    yuzu_gw_guardian_store:agent_count(Agent) + ?RESERVE_ENTRIES =< MaxPerAgent
        andalso yuzu_gw_guardian_store:agent_bytes(Agent) + ?RESERVE_BYTES
                    =< yuzu_gw_guardian_store:agent_bytes_limit(MaxBytes).

%% Holds (plan v3 2.2 row 2, 4.1) and the reaper of the rows that have no session (row 15).
%%
%% Every `owed' and `no_custody' row is looked up in the registry once per tick, and what that
%% says decides which of the two things happens to it; neither can use up the other's place
%% (plan v3 R2):
%%  - an agent WITH a live session: its `owed' row, unless the agent has answered `held' to the
%%    row's current hold, is a candidate for a new hold when its last hold is 60 s old (or it
%%    never was sent one), with a new id and no limit on how often, at most 500 in a tick: the
%%    ones never sent a hold first, then the longest waiting. The candidates are only rows with a
%%    session, so rows nobody can be sent a hold never take one of the 500 places. The first
%%    hold of a row is normally sent by whoever made the row (first_hold/1), so those rows are
%%    only renewals; a row made without one (a test, a lost cast) is served here. The id goes on
%%    the row first, by a swap of exactly the row read, so the reply to it finds it; a lost swap
%%    sends nothing (the row changed, and its writer sends what it needs to). A row of a LIVE
%%    session is never deleted here, whatever the agent has or has not answered: silence is
%%    handled by the signals (hold again, the replay timeout), never by deleting the row.
%%  - an agent with NO session (the registry answers `error': none, or the process is gone):
%%    nothing is sent and the row is kept; the absence clock starts (or goes on), whatever the
%%    row's state or hold: `owed' acknowledged or not, or `no_custody'. A row whose agent has been
%%    without a session for 120 s, unbroken, is deleted if it is still the row this tick read.
%%    The clock is the tick's own (monotonic ms), and a session that returns clears it.
%%  - a registry that cannot answer (`{error, unavailable}': it is restarting, its table is
%%    gone) is no evidence either way: the row is left alone and its clock is cleared, so the 120 s
%%    count again from the first tick that is told the session is missing.
%% An `asked' row is not looked at: its own timeout (60 to 180 s) turns it into an `owed' row,
%% which this pass then reaps if its agent is gone.
hold(Now, #sig{absent = Absent} = Sig) ->
    Rows = yuzu_gw_guardian_store:owed_rows() ++ yuzu_gw_guardian_store:no_custody_rows(),
    {Live, Gone, Absent1} = split_by_session(Rows, Absent),
    Sig1 = Sig#sig{absent = Absent1},
    Sig2 = lists:foldl(fun({Agent, Row}, Acc) -> absent(Now, Agent, Row, Acc) end, Sig1, Gone),
    Due = [Row || #{state := owed, hold_acked := false} = Row <- Live, hold_due(Row, Now)],
    Ordered = lists:sort(fun(#{hold_ms := A}, #{hold_ms := B}) -> hold_order(A) =< hold_order(B) end,
                         Due),
    lists:foldl(fun(Row, Acc) -> hold_one(Now, Row, Acc) end, Sig2,
                lists:sublist(Ordered, ?HOLDS_PER_TICK)).

%% The rows with a live session (the rows only), the rows with none (with their agent), and the
%% absence clocks cut to the agents that have a row and have none: an agent seen live, or of
%% which the registry could not say, starts over.
split_by_session(Rows, Absent) ->
    {Live, Gone, Keep} =
        lists:foldl(fun({Agent, Row}, {L, G, K}) ->
                            case yuzu_gw_registry:lookup_local_session(Agent) of
                                {ok, _Session}      -> {[Row | L], G, K};
                                {error, unavailable} -> {L, G, K};
                                _NoSession          ->
                                    {L, [{Agent, Row} | G], case Absent of
                                                                #{Agent := First} -> K#{Agent => First};
                                                                _                 -> K
                                                            end}
                            end
                    end, {[], [], #{}}, Rows),
    {Live, Gone, Keep}.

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
        {error, unavailable} ->
            Sig;
        _NoSession ->
            %% the session went since this tick's read: the clock the pass keeps goes on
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
%% streaming (hold_on_entry/2) and the tick renews it. The cast is a second step after the mark
%% and can be handled after the tick has asked for a replay (a different process): the session
%% then drops it (the row is no longer `owed') and writes the row's own hold before the replay,
%% so the first hold still precedes the first replay (COD-05).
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
