%%%-------------------------------------------------------------------
%%% @doc A bound on the agent owner starts in flight.
%%%
%%% An agent's Register is answered from a pending row; its owner process
%%% (yuzu_gw_agent) is started by the Subscribe that follows, through the one
%%% agent supervisor and then the one registry. When either is behind, a
%%% Subscribe waits, the agent gives up and registers again, and its abandoned
%%% start is still worked off later: the further behind the gateway is, the
%%% more work arrives per second. This module counts the starts in flight so
%%% the gateway can refuse work it would finish too late.
%%%
%%% start_begin/4 records a start when the Subscribe handler has taken the
%%% agent's pending row and is about to ask for an owner;
%%% start_done/1 removes it when the registration is decided (registered,
%%% refused, or the owner ended without registering). backlog/0 is their
%%% number. register_admission/0 refuses a Register while it is at or above
%%% `owner_start_backlog_max' (default ?DEFAULT_BACKLOG_MAX, 0 = no bound, at
%%% most ?BACKLOG_MAX_LIMIT; anything else reads as the default): the Register
%%% handler answers UNAVAILABLE before it reserves anything or calls the
%%% server, so a refused agent costs one request and backs off
%%% (agents/core/src/agent.cpp: a failed Register grows the reconnect delay).
%%% The refusal carries how long to stay away as a trailer field
%%% (retry_delay_ms/0, yuzu_gw_retry_hint).
%%% The Subscribe of an agent that already holds a pending registration is
%%% never refused for the backlog: its Register was paid for upstream. So the
%%% starts in flight can pass the bound, by the Subscribes of the Registers
%%% that were admitted below it. The upstream permits limit the rate at which
%%% those Registers are admitted, not how many of them have accumulated.
%%%
%%% The record of a start in flight also carries the session, the connection
%%% of the Subscribe stream and the Subscribe handler that asked for the owner
%%% (the process that wrote the record). Three things read them:
%%%   - heartbeat admission admits the session while its owner is not
%%%     registered yet (in_flight_session/2): Subscribe took the pending row,
%%%     and until the owner's registry call returns no other table holds the
%%%     session. Only while the handler is alive: a session whose Subscribe
%%%     stream has ended is not held by anything.
%%%   - the registry counts the starts in flight on a connection against
%%%     `max_sessions_per_connection' (starts_on_connection/2, read from a
%%%     second table keyed by connection): Subscribe took the pending row that
%%%     held the slot, and the live row that will hold it is not written yet.
%%%     The handler writes the entry as soon as it has taken the pending row
%%%     (yuzu_gw_agent_service:start_owner/2), and the registry reads the
%%%     pending rows before the starts.
%%%   - the sweep below.
%%%
%%% The tables are public ETS tables created with the owner table
%%% (yuzu_gw_agent_sup:ensure_owner_table/0) and owned by the same process, so
%%% they outlive a restart of the agent supervisor. Every function tolerates a
%%% missing table (a caller without it, as in a unit test, is never bounded and
%%% never crashes): the bound is protection, not a correctness condition.
%%%
%%% A record that nobody removes. The Subscribe handler that wrote a record is
%%% stopped by an exit signal when its stream ends, wherever it is; if that is
%%% after the record and before its start request reached the supervisor, no
%%% owner will ever remove the record. That stretch is short (the connection's
%%% quota is asked, the row is written), and a
%%% record left in it is swept: register_admission/0
%%% removes the records that are older than ?STALE_MS AND whose handler is
%%% dead, at most once a second while the bound is met and once in
%%% ?IDLE_SWEEP_MS otherwise (so also with the bound switched off, where
%%% nothing else would ever remove them), and gives back the owner-table row
%%% of a swept record whose owner never ran.
%%%
%%% What the sweep never removes: the record of a handler that is alive. That
%%% handler is still inside yuzu_gw_agent_sup:start_agent/2 (waiting for the
%%% supervisor to take its request, which has no time limit, or for the
%%% registration, which has one), it removes its record on every way out, and
%%% the work it asked for is still to be done; so while a supervisor is held
%%% back, however long, the starts that wait for it stay counted and the bound
%%% stays met. The record of a dead handler whose request did reach the
%%% supervisor is removed by its owner, which ends without registering as
%%% soon as it runs (yuzu_gw_agent:registering/3); the sweep removes it
%%% earlier only when it is old, and such an owner then finds no row and ends
%%% the same way, counted the same way (yuzu_gw_agent:init/1). So after a long stall in which agents
%%% gave up, admission reopens for the starts they abandoned, not for the ones
%%% still waited for.
%%%
%%% The sweep runs in a Register handler, which can be stopped like any other.
%%% It removes the record LAST: a sweep cut short leaves the record, and the
%%% next one finishes the job (every step before it is idempotent).
%%%
%%% Not a process: no behaviour.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_owner_admission).

-export([ensure_tables/0,
         register_admission/0,
         retry_delay_ms/0,
         start_begin/4,
         start_done/1,
         start_session/1,
         backlog/0,
         in_flight_session/2,
         starts_on_connection/2]).

-ifdef(TEST).
-export([age_start/2, sweep_now/0, forget_sweeps/0]).
-endif.

%% A start in flight: {Key, At, SessionId, ConnKey, Handler}.
-define(STARTS, yuzu_gw_owner_starts).
%% The same starts by connection, for the per-connection session cap:
%% {ConnKey, Key, AgentId, Handler} (a bag). Written after the record and
%% removed before it, so an entry never outlives its record.
-define(CONNS, yuzu_gw_owner_start_conns).
-define(STAMP_KEY, {?MODULE, stale_sweep_stamp}).

%% The default. A gateway that is keeping up holds a few hundred starts in
%% flight, and more with TLS when the handshakes take all of its CPUs, still
%% below this in fleet tests, so 4000 does not refuse a healthy gateway; and it is
%% small enough that the starts which waited behind a held supervisor do not
%% put the registry far behind when the supervisor resumes (at twice this the
%% registry's queue was several times longer in the same test). The bound is a
%% guard for a supervisor that stops or stalls: a fleet that only reconnects
%% fast stayed below it in fleet tests, and what refuses such a fleet first, if
%% anything does, is the upstream regulator's register queue.
-define(DEFAULT_BACKLOG_MAX, 4000).
-define(BACKLOG_MAX_LIMIT, 1000000).
%% A start record older than this whose handler is dead is removed by the
%% sweep (its owner has had the time to remove it, if it has one).
-define(STALE_MS, 120000).
%% How often the stale records are looked for while the bound is met, and
%% while it is not.
-define(BUSY_SWEEP_MS, 1000).
-define(IDLE_SWEEP_MS, 10000).

%%--------------------------------------------------------------------
%% API
%%--------------------------------------------------------------------

%% @doc Create the tables that do not exist; the caller owns them then.
-spec ensure_tables() -> ok.
ensure_tables() ->
    Created = case ets:whereis(?STARTS) of
        undefined ->
            ?STARTS = ets:new(?STARTS, [named_table, public, set, {read_concurrency, true},
                                        {write_concurrency, true}]),
            true;
        _ ->
            false
    end,
    case ets:whereis(?CONNS) of
        undefined ->
            ?CONNS = ets:new(?CONNS, [named_table, public, bag, {read_concurrency, true},
                                      {write_concurrency, true}]);
        _ ->
            ?CONNS
    end,
    case persistent_term:get(?STAMP_KEY, undefined) of
        undefined -> persistent_term:put(?STAMP_KEY, atomics:new(1, [{signed, true}]));
        _         -> ok
    end,
    %% Says so when the configured bound is not usable (backlog_max/0), and the
    %% same for the retry delay of a refusal: once, by the call that creates
    %% the table (the top supervisor's, when the gateway starts), not by every
    %% later call (the agent supervisor's, at each of its starts).
    case Created of
        true ->
            _ = yuzu_gw_env:env_int(owner_start_backlog_max, ?DEFAULT_BACKLOG_MAX, 0,
                                    ?BACKLOG_MAX_LIMIT),
            ok = yuzu_gw_retry_hint:check_env();
        false ->
            ok
    end,
    ok.

%% @doc How long a Register refused for the backlog should stay away, in
%% milliseconds, for the trailer of its refusal: longer the further the starts
%% in flight are past the bound (yuzu_gw_retry_hint:backlog_delay_ms/2). 0: no
%% hint is sent.
-spec retry_delay_ms() -> non_neg_integer().
retry_delay_ms() ->
    yuzu_gw_retry_hint:backlog_delay_ms(backlog(), backlog_max()).

%% @doc May a Register go on (to its reservation and the server)?
%% `{busy, owner_start_backlog}': too many owner starts are in flight. Reads
%% only (apart from removing records nobody will remove).
-spec register_admission() -> ok | {busy, owner_start_backlog}.
register_admission() ->
    case over_backlog() of
        true  -> {busy, owner_start_backlog};
        false -> ok
    end.

%% @doc Record the start of an owner under the owner-table key Key, for the
%% session SessionId of the agent AgentId on the connection ConnKey of its
%% Subscribe stream. The CALLER is recorded as the handler that waits for the
%% start: call it from the process that goes on to ask the supervisor.
-spec start_begin(reference(), term(), yuzu_gw_conn:key(), term()) -> ok.
start_begin(Key, SessionId, ConnKey, AgentId) ->
    Handler = self(),
    try
        true = ets:insert(?STARTS, {Key, erlang:monotonic_time(millisecond), SessionId,
                                    ConnKey, Handler}),
        index_connection(ConnKey, Key, AgentId, Handler)
    catch
        error:badarg -> ok
    end.

index_connection(undefined, _Key, _AgentId, _Handler) ->
    ok;
index_connection(ConnKey, Key, AgentId, Handler) ->
    true = ets:insert(?CONNS, {ConnKey, Key, AgentId, Handler}),
    ok.

%% @doc The start under Key is decided (or will never be): no longer in flight.
%% Idempotent; the owner and the Subscribe handler both call it. The
%% connection's entry goes first, the record last (the record is how a call
%% cut short is found again).
-spec start_done(reference() | undefined) -> ok.
start_done(undefined) ->
    ok;
start_done(Key) ->
    try
        case ets:lookup(?STARTS, Key) of
            [{_, _At, _SessionId, ConnKey, _Handler}] when ConnKey =/= undefined ->
                true = ets:match_delete(?CONNS, {ConnKey, Key, '_', '_'});
            _ ->
                true
        end,
        true = ets:delete(?STARTS, Key),
        ok
    catch
        error:badarg -> ok
    end.

%% @doc The session the start under Key was recorded for; `undefined' when
%% there is no record (or it names no session). For the owner-table cleanup of
%% an owner that finds its row already removed (yuzu_gw_agent_sup:owner_delete/1).
-spec start_session(reference()) -> term().
start_session(Key) ->
    try ets:lookup(?STARTS, Key) of
        [{_, _At, SessionId, _ConnKey, _Handler}] -> SessionId;
        _                                         -> undefined
    catch
        error:badarg -> undefined
    end.

%% @doc The number of owner starts in flight.
-spec backlog() -> non_neg_integer().
backlog() ->
    case ets:info(?STARTS, size) of
        N when is_integer(N) -> N;
        _                    -> 0
    end.

%% @doc The connection of the Subscribe stream whose owner start under Key is
%% in flight for SessionId, or `error': no such start, it names another
%% session, or the handler that asked for it is dead (its stream has ended, so
%% nothing holds the session: its owner, if one runs, ends without
%% registering).
-spec in_flight_session(reference(), term()) -> {ok, yuzu_gw_conn:key()} | error.
in_flight_session(Key, SessionId) ->
    try ets:lookup(?STARTS, Key) of
        [{_, _At, SessionId, ConnKey, Handler}] ->
            case alive(Handler) of
                true  -> {ok, ConnKey};
                false -> error
            end;
        _ ->
            error
    catch
        error:badarg -> error
    end.

%% @doc The agent ids, other than AgentId, of the owner starts in flight on the
%% connection ConnKey whose handler is alive; one entry per start. For the
%% registry's per-connection session cap: each is a session that Subscribe has
%% taken out of the pending table and that is not in the routing table yet.
%% AgentId's own start is left out (its live row is what the caller is about
%% to write, or what a new registration of that agent replaces).
-spec starts_on_connection(yuzu_gw_conn:key(), term()) -> [term()].
starts_on_connection(undefined, _AgentId) ->
    [];
starts_on_connection(ConnKey, AgentId) ->
    try
        [A || {_, _Key, A, Handler} <- ets:lookup(?CONNS, ConnKey), A =/= AgentId,
              alive(Handler)]
    catch
        error:badarg -> []
    end.

%%--------------------------------------------------------------------
%% Internal
%%--------------------------------------------------------------------

%% Read at every Register, so a change on a running gateway takes effect at
%% once; an invalid value reads as the default WITHOUT a log line here (it
%% would be one line per Register). ensure_tables/0 logs it when the gateway
%% starts.
backlog_max() ->
    case application:get_env(yuzu_gw, owner_start_backlog_max, ?DEFAULT_BACKLOG_MAX) of
        Max when is_integer(Max), Max >= 0, Max =< ?BACKLOG_MAX_LIMIT -> Max;
        _                                                             -> ?DEFAULT_BACKLOG_MAX
    end.

%% At or over the bound, after the stale records are gone. The stale records
%% are looked for on every call, bound or no bound (see the module doc).
over_backlog() ->
    case backlog() of
        0 ->
            false;
        N ->
            case backlog_max() of
                Max when Max > 0, N >= Max ->
                    sweep_stale(?BUSY_SWEEP_MS),
                    backlog() >= Max;
                _ ->
                    sweep_stale(?IDLE_SWEEP_MS),
                    false
            end
    end.

%% Remove the old start records whose handler is dead, and the owner-table row
%% of each whose owner never ran; at most once in EveryMs, by the one caller
%% that moves the stamp.
sweep_stale(EveryMs) ->
    Now = erlang:monotonic_time(millisecond),
    case due(Now, EveryMs) of
        true  -> sweep_older_than(Now - ?STALE_MS);
        false -> ok
    end.

sweep_older_than(Before) ->
    try ets:select(?STARTS, [{{'$1', '$2', '$3', '_', '$4'}, [{'<', '$2', Before}],
                             [{{'$1', '$3', '$4'}}]}]) of
        Old ->
            case [{Key, SessionId} || {Key, SessionId, Handler} <- Old, not alive(Handler)] of
                [] ->
                    ok;
                Abandoned ->
                    %% The row (and its session entry) first, the record last:
                    %% see the module doc.
                    lists:foreach(fun({Key, SessionId}) ->
                                          ok = yuzu_gw_agent_sup:drop_unstarted(Key, SessionId),
                                          ok = start_done(Key)
                                  end, Abandoned),
                    logger:warning("Removed ~b owner start record(s) older than ~b s whose "
                                   "Subscribe stream had ended and that nothing had finished",
                                   [length(Abandoned), ?STALE_MS div 1000])
            end
    catch
        error:badarg -> ok
    end.

%% The handler is always a process of this node (start_begin/4 records its
%% caller).
alive(Pid) when is_pid(Pid), node(Pid) =:= node() -> is_process_alive(Pid);
alive(_)                                          -> false.

due(Now, EveryMs) ->
    case persistent_term:get(?STAMP_KEY, undefined) of
        undefined ->
            false;
        Ref ->
            Last = atomics:get(Ref, 1),
            (Last =:= 0 orelse Now - Last >= EveryMs)
                andalso atomics:compare_exchange(Ref, 1, Last, Now) =:= ok
    end.

-ifdef(TEST).
%% The sweep, now, whatever the stamp says.
sweep_now() ->
    sweep_older_than(erlang:monotonic_time(millisecond) - ?STALE_MS).

%% As if no stale sweep had ever run: the next one is due.
forget_sweeps() ->
    case persistent_term:get(?STAMP_KEY, undefined) of
        undefined -> ok;
        Ref       -> atomics:put(Ref, 1, 0)
    end.

%% Make the start record under Key look Ms milliseconds older.
age_start(Key, Ms) ->
    [{Key, At, Sid, Conn, Handler}] = ets:lookup(?STARTS, Key),
    true = ets:insert(?STARTS, {Key, At - Ms, Sid, Conn, Handler}),
    ok.
-endif.
