%%%-------------------------------------------------------------------
%%% @doc simple_one_for_one supervisor for yuzu_gw_agent processes (the
%%% per-agent "owners").
%%%
%%% Each connected agent gets one owner process, started dynamically when the
%%% agent's Subscribe bidi stream arrives.
%%%
%%% == An owner that dies abnormally is restarted (OWNER-RESTART, #5695) ==
%%%
%%% Children are `transient': an owner that ends `normal' or `shutdown' (the
%%% agent disconnected, a refused registration, a planned stop) is not
%%% restarted; one that dies any other way (an exception, a kill) is. The
%%% restarted owner sends the DISCONNECTED notice for the session its
%%% predecessor held and then tries to recover the agent: it re-attaches to the
%%% agent's Subscribe stream if that is still open and re-establishes the
%%% session, so commands flow again without the agent reconnecting. See
%%% yuzu_gw_agent's `recovering' state.
%%%
%%% What survives the crash is the owner's row in the owner table
%%% (yuzu_gw_owner_sessions, see below), which start_agent/1,2 writes before the
%%% child is started. The child's start argument is only the row's key (and the
%%% caller's alias), so the supervisor, which keeps the start argument of a
%%% transient child for its restarts, holds no RegisterRequest and prints none
%%% in a report.
%%%
%%% Restart intensity (agent_restart_intensity, default 2000, within
%%% agent_restart_period_s, default 10). Intensity is shared by all children of
%%% a simple_one_for_one supervisor, so it is a fleet-wide number, sized so
%%% that isolated crashes never reach it and a crash of most of the fleet's
%%% owners does:
%%%   - each owner has its own budget too (yuzu_gw_agent: at most 3 restarts in
%%%     60 s, then it gives up after sending its DISCONNECTED and ends
%%%     `normal', which costs the supervisor nothing), so one agent in a crash
%%%     loop costs at most 3 restarts a minute;
%%%   - a loss of 10% of a 5,000-agent gateway's owners at once (500) restarts
%%%     without escalation;
%%%   - a fault that crashes more than 2000 owners within 10 s is a fault of
%%%     the gateway, not of an agent, and escalates: this supervisor exits, the
%%%     gateway supervisor (yuzu_gw_sup, one_for_one, 10 restarts in 60 s)
%%%     starts a fresh one. On the way down every owner still running ends
%%%     with `shutdown' and sends its own DISCONNECTED (owners trap exits for
%%%     this) and its stream closes, so those agents reconnect by their own
%%%     retry. The fresh supervisor starts a restarted owner for every row an
%%%     owner left behind without a successor (resume_orphans/1), which sends
%%%     that session's DISCONNECTED and recovers it if its stream is still
%%%     open. If the fault persists, yuzu_gw_sup's own intensity stops the
%%%     application, and the node's supervisor (container, systemd) restarts
%%%     the gateway: the OTP escalation, each step a larger restart.
%%% Raise agent_restart_intensity for a gateway that holds far more than
%%% 5,000 agents (about 40% of the agents per gateway keeps the same margins).
%%%
%%% The child's start function (yuzu_gw_agent:start_owner/1) returns as soon as
%%% the process exists, without waiting for its init/1; the agent registers as
%%% its first event. So start_child never waits for the child or the registry,
%%% and one slow registration does not hold every other Subscribe (and this
%%% supervisor's handling of child exits) behind it. start_agent/1,2 waits for
%%% the outcome in the caller. A start cannot fail, so a restart never counts
%%% twice against the intensity.
%%%
%%% == What a start costs when this supervisor is behind ==
%%%
%%% The start function used to be gen_statem:start_link/3, whose
%%% proc_lib:sync_start/2 waits for the child's acknowledgement in a receive
%%% that reads past every message already queued here (and, for a child that
%%% is gone by then, a second time in demonitor(Ref, [flush])). With L
%%% messages queued one start used about L reductions, so a backlogged
%%% supervisor started owners more slowly the further behind it was.
%%% start_owner/1 has no such receive, and init/1 keeps this process's message
%%% queue off its heap, so a collection does not copy a long queue either: a
%%% start then costs the same whatever the backlog
%%% (yuzu_gw_owner_admission_tests checks the reductions).
%%% Keep both: a start function that waits for its child brings the first
%%% cost back, an on-heap queue the second.
%%%
%%% == The bound on starts in flight (yuzu_gw_owner_admission) ==
%%%
%%% Every start in flight is recorded (by start_agent/1, or by the Subscribe
%%% handler before it calls start_agent/2), with the handler that waits
%%% for it. The Register handler refuses new registrations while
%%% `owner_start_backlog_max' or more starts are in flight; a start stays
%%% counted for as long as its handler waits. A start whose Subscribe stream
%%% is gone by the time the owner runs (its request waited here longer than
%%% the agent did) ends in the owner before it registers anything
%%% (yuzu_gw_agent's registering state).
%%%
%%% == The owner table ==
%%%
%%% A named public ETS set, one row per owner instance:
%%%   {Key, Args, StreamHomeId, Announced, Restarts, OwnerPid, ConnectedAt}
%%% Args is the start map of the owner (the session, its stream, the
%%% RegisterRequest; the agent info only when it differs from the request's
%%% own), StreamHomeId the id the first owner minted, Announced the last
%%% stream-status notice sent for the session (none | connected | disconnected
%%% | ending), Restarts the restart times inside the budget window. The row is
%%% written by start_agent/1,2 and by the owner, and deleted by the owner when it
%%% ends for good. Beside each row, {{session, SessionId}, Key} finds it by
%%% session (held_session/1).
%%%
%%% Heartbeats while an owner is restarted. The registry drops a dead owner's
%%% session index row at once, and the restarted owner indexes the session again
%%% only once its predecessor's DISCONNECTED has settled upstream; under a mass
%%% crash that waits behind the other owners' notices (hundreds of ms at 500
%%% at once). A heartbeat refused in that gap is NOT_FOUND, and the agent drops
%%% the very stream the owner is recovering and registers a new session (2 of
%%% 500 killed owners at 5,000 agents on a 16-core host). So heartbeat
%%% admission falls back to this table: a session whose row names a dead owner,
%%% or says a successor is recovering it, is still held by this gateway, on
%%% the connection the row names (held_session/1). A live owner that holds its
%%% session but is missing from the registry (the registry restarted) is not:
%%% those heartbeats fail closed, as before.
%%%
%%% Heartbeats while an owner is being STARTED. Subscribe takes the session's
%%% pending row before it asks for the owner, and the registry indexes the
%%% session only when the owner's registry call is handled. In between no
%%% table held the session: a heartbeat in that gap was refused NOT_FOUND
%%% whatever the load (the gap is microseconds on an idle gateway and as long
%%% as this supervisor's and the registry's backlog on a busy one), and the
%%% agent dropped its connection and registered again. held_session/1 now
%%% admits it too: a row never announced whose start is in flight and whose
%%% Subscribe handler is alive (yuzu_gw_owner_admission:in_flight_session/2) is
%%% held on the connection of its Subscribe stream, the connection the
%%% registry will bind it to. While it is in flight the start also counts
%%% against the per-connection session cap (yuzu_gw_registry).
%%%
%%% The table is owned by yuzu_gw_sup (created in its init/1), so it outlives a
%%% restart of this supervisor; a supervisor started without yuzu_gw_sup
%%% (tests) creates and owns it itself.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_agent_sup).
-behaviour(supervisor).

-export([start_link/0, start_agent/1, start_agent/2, count/0]).
-export([init/1]).
%% The owner table (yuzu_gw_agent, yuzu_gw_sup).
-export([ensure_owner_table/0, owner_row/1, owner_claim/2, owner_set/2, owner_delete/1]).
%% The stored RegisterRequest of a row, for the registration replay (yuzu_gw_registry).
-export([owner_register_req/1]).
%% Heartbeat admission while an owner is being restarted (yuzu_gw_heartbeat_admission).
-export([held_session/1]).
%% The row of a start nothing finished (yuzu_gw_owner_admission's sweep).
-export([drop_unstarted/1, drop_unstarted/2]).

-ifdef(TEST).
%% The row insert, tested without a supervisor.
-export([owner_insert/2]).
-endif.

-define(SERVER, ?MODULE).
-define(OWNERS, yuzu_gw_owner_sessions).
-define(DEFAULT_INTENSITY, 2000).
-define(DEFAULT_PERIOD_S, 10).

-type owner_row() :: #{args := map(), home := binary() | undefined,
                       announced := none | connected | disconnected | ending,
                       restarts := [integer()], pid := pid() | undefined,
                       connected_at := integer() | undefined}.
-export_type([owner_row/0]).

%%--------------------------------------------------------------------
%% API
%%--------------------------------------------------------------------

%% @doc Start the supervisor, then a restarted owner for every row a previous
%% instance's owners left behind (see the module doc).
start_link() ->
    case supervisor:start_link({local, ?SERVER}, ?MODULE, []) of
        {ok, Pid} ->
            resume_orphans(Pid),
            {ok, Pid};
        Other ->
            Other
    end.

%% @doc Start a new agent process for an incoming Subscribe stream and
%% return once its registration is decided: `{ok, Pid}' with the agent in the
%% routing table, `{error, session_limit | registry_unavailable}' when it was
%% refused (the process is then gone). The supervisor is free as soon as the
%% process exists; the wait is in the caller (yuzu_gw_agent:await_registration/2).
%%
%% Args holds the RegisterRequest (enrollment_token, machine_certificate,
%% csr_pem). It goes into the owner table, not into the child's start argument.
%% A start_child that exits (this supervisor is not running) exits the CALLER,
%% a gRPC handler process, with a reason that embeds the call; it is turned
%% into the fixed {error, agent_sup_unavailable}, and the reason is not logged
%% (see yuzu_gw_safe_call).
-spec start_agent(map()) -> {ok, pid()} | {error, term()}.
start_agent(Args) ->
    Key = make_ref(),
    try
        ok = yuzu_gw_owner_admission:start_begin(Key, maps:get(session_id, Args, undefined),
                                                 maps:get(conn_key, Args, undefined),
                                                 maps:get(agent_id, Args, undefined)),
        start_agent(Key, Args)
    after
        %% Decided, or never to be: the owner removes the record as soon as it
        %% is registered, this covers every other way out that this process
        %% lives to see (see below for the rest).
        yuzu_gw_owner_admission:start_done(Key)
    end.

%% @doc The same, for a caller that has written the start record under Key
%% itself (yuzu_gw_owner_admission:start_begin/4, from this process) and
%% removes it on every way out (start_done/1), as start_agent/1 does. The
%% Subscribe handler writes the record as soon as it has taken the agent's
%% pending row (yuzu_gw_agent_service:start_owner/2).
-spec start_agent(reference(), map()) -> {ok, pid()} | {error, term()}.
start_agent(Key, Args) ->
    %% The order matters. The caller is a gRPC handler,
    %% which the transport stops with an exit signal when its stream ends (a
    %% closed connection, a reset): it then ends wherever it is, and the
    %% `after' of its start does not run. Whatever it wrote before the
    %% request reached this supervisor has no owner to remove it.
    %%
    %% 1. The start record is there before this is called. Everything written
    %%    from here on is found
    %%    through it: a record nothing finished is swept when it is old and
    %%    this process is dead, and takes the row of an owner that never ran
    %%    with it (yuzu_gw_owner_admission, drop_unstarted/2).
    %% 2. Then the row and its session entry.
    %% 3. Then the request.
    Slim = slim_args(maps:remove(registered_ack, Args)),
    SessionId = maps:get(session_id, Args, undefined),
    %% No table means no supervisor (it creates the table if yuzu_gw_sup did
    %% not): the start_child below then fails as for any absent supervisor.
    _ = insert_row(Key, Slim),
    _ = index_session(SessionId, Key),
    Alias = alias([reply]),
    case yuzu_gw_safe_call:guard(?SERVER,
                                 fun() ->
                                     supervisor:start_child(
                                       ?SERVER, [#{owner_key => Key, registered_ack => Alias}])
                                 end,
                                 agent_sup_unavailable) of
        {ok, Pid} when is_pid(Pid) ->
            case yuzu_gw_agent:await_registration(Pid, Alias) of
                {error, _} = Error ->
                    %% start_child returns before the child's init/1 has run,
                    %% so a child that ended before it (this supervisor went
                    %% down in between) leaves the row as this call wrote it,
                    %% with no owner to remove it.
                    drop_unstarted(Key),
                    Error;
                Registered ->
                    Registered
            end;
        Other ->
            unalias(Alias),
            owner_delete(Key),
            Other
    end.

%% @doc Remove the row under Key when no owner ever ran for it (it has no stream
%% home: init/1 claims the row with one first, owner_claim/2). A row with a
%% home is its owner's, or its restarted successor's, to remove. Also called
%% for a start record that is swept (yuzu_gw_owner_admission): an owner started
%% for such a row after all finds no row and ends (yuzu_gw_agent:init/1).
-spec drop_unstarted(reference()) -> ok.
drop_unstarted(Key) ->
    drop_unstarted(Key, undefined).

%% @doc The same, for a caller that knows the session the start was for
%% (SessionId, from the start record): the session entry of a row that is
%% already gone is removed too, so a removal that was cut short after the row
%% is finished by the next call. Does NOT touch the start record: the sweep
%% removes that last.
%%
%% The row is removed by ONE conditional delete (it matches only a row without
%% a home), and the owner claims it by one update of an existing row: whichever
%% comes first, the other finds nothing to do. A read of the home followed by
%% a separate delete could remove a row its owner had claimed in between.
-spec drop_unstarted(reference(), term()) -> ok.
drop_unstarted(Key, SessionId) ->
    try ets:lookup(?OWNERS, Key) of
        [{Key, Args, undefined, _, _, _, _}] ->
            case ets:select_delete(?OWNERS, [{{Key, '_', undefined, '_', '_', '_', '_'},
                                              [], [true]}]) of
                1 -> unindex_session(session_of(Args), Key);
                0 -> ok
            end;
        [_Claimed] ->
            ok;
        [] ->
            unindex_session(SessionId, Key)
    catch
        error:badarg -> ok
    end.

unindex_session(SessionId, Key) when is_binary(SessionId), SessionId =/= <<>> ->
    _ = ets:delete_object(?OWNERS, {{session, SessionId}, Key}),
    ok;
unindex_session(_SessionId, _Key) ->
    ok.

%% @doc Return the number of active agent processes.
-spec count() -> non_neg_integer().
count() ->
    proplists:get_value(active, supervisor:count_children(?SERVER), 0).

%% @doc Create the owner table if it does not exist; the caller owns it then.
-spec ensure_owner_table() -> ok.
ensure_owner_table() ->
    ok = yuzu_gw_owner_admission:ensure_tables(),
    case ets:whereis(?OWNERS) of
        undefined ->
            ?OWNERS = ets:new(?OWNERS, [named_table, public, set, {read_concurrency, true},
                                        {write_concurrency, true}]),
            ok;
        _ ->
            ok
    end.

%% @doc The owner row under Key, or `none' (no row, or no table).
-spec owner_row(reference()) -> {ok, owner_row()} | none.
owner_row(Key) ->
    try ets:lookup(?OWNERS, Key) of
        [{Key, Args, Home, Announced, Restarts, Pid, ConnectedAt}] ->
            {ok, #{args => restore_args(Args), home => Home, announced => Announced,
                   restarts => Restarts, pid => Pid, connected_at => ConnectedAt}};
        [] ->
            none
    catch
        error:badarg -> none
    end.

%% @doc Claim the row under Key for the calling owner process: set its stream
%% home and its pid, in one update. `false' when the row is not there (it was
%% never written, or drop_unstarted/2 removed it first): the caller then owns
%% nothing and must not register.
-spec owner_claim(reference(), binary()) -> boolean().
owner_claim(Key, Home) ->
    try ets:update_element(?OWNERS, Key, [{position(home), Home}, {position(pid), self()}])
    catch
        error:badarg -> false
    end.

%% @doc The RegisterRequest kept in the row under Key, or `#{}' when there is no
%% row (the owner ended for good) or no table. The registration replay reads it
%% here: the registry row keeps only the row's key, so the request is stored
%% once per agent. Reads only the start-arguments element of the row.
-spec owner_register_req(reference()) -> map().
owner_register_req(Key) ->
    try ets:lookup_element(?OWNERS, Key, 2) of
        #{register_req := Req} when is_map(Req) -> Req;
        _                                       -> #{}
    catch
        error:badarg -> #{}
    end.

%% @doc Update fields of the row under Key (a missing row or table is ignored).
-spec owner_set(reference() | undefined, [{home | announced | restarts | pid | connected_at,
                                          term()}]) -> ok.
owner_set(undefined, _Fields) ->
    ok;
owner_set(Key, Fields) ->
    Pos = [{position(F), V} || {F, V} <- Fields],
    try ets:update_element(?OWNERS, Key, Pos) of
        _ -> ok
    catch
        error:badarg -> ok
    end.

%% @doc Delete the row under Key, and its session entry.
-spec owner_delete(reference() | undefined) -> ok.
owner_delete(undefined) ->
    ok;
owner_delete(Key) ->
    try ets:lookup(?OWNERS, Key) of
        [{Key, Args, _, _, _, _, _}] ->
            _ = ets:delete_object(?OWNERS, {{session, session_of(Args)}, Key}),
            true = ets:delete(?OWNERS, Key);
        [] ->
            %% The row went without its session entry when a sweep was cut
            %% short after the row (drop_unstarted/2). The start record, which
            %% the sweep leaves for last, still names the session: finish the
            %% job here, before the record goes below and nothing names the
            %% entry any more.
            unindex_session(yuzu_gw_owner_admission:start_session(Key), Key)
    catch
        error:badarg -> ok
    end,
    %% A row that goes is no start in flight (a start that ended unregistered).
    %% Last: a caller stopped part-way leaves the start record, through which
    %% the sweep finds what is left (yuzu_gw_owner_admission).
    yuzu_gw_owner_admission:start_done(Key).

%% @doc The connection key of SessionId while its owner is being restarted:
%% the row names an owner that is dead (killed, its successor not yet running)
%% or says `disconnected' (a successor sent the DISCONNECTED and is recovering
%% the session), and the registry does not route the agent to a live process
%% under another session. Also the connection key of a session whose owner is
%% still being started (never announced, its start in flight and its Subscribe
%% handler alive; see the module doc). Else `error': no row or table, never announced, being
%% ended on purpose (`ending'), superseded by a newer registration of the agent,
%% or a live owner that holds the session as `connected' but is missing from the
%% registry (the registry restarted and lost its rows: those heartbeats still
%% fail closed, so the agent registers again). A few ETS lookups; called only
%% when the registry's session index misses.
-spec held_session(term()) -> {ok, yuzu_gw_conn:key()} | error.
held_session(SessionId) when is_binary(SessionId), SessionId =/= <<>> ->
    try ets:lookup(?OWNERS, {session, SessionId}) of
        [{_, Key}] ->
            held_row(Key, SessionId);
        [] ->
            error
    catch
        error:badarg -> error
    end;
held_session(_SessionId) ->
    error.

%% A start in flight is decided first and from its own small record: the owner
%% row holds the whole RegisterRequest, which a heartbeat must not copy.
held_row(Key, SessionId) ->
    case yuzu_gw_owner_admission:in_flight_session(Key, SessionId) of
        {ok, ConnKey} ->
            case announced(Key) of
                none -> {ok, ConnKey};
                _    -> restarting_row(Key, SessionId)
            end;
        error ->
            restarting_row(Key, SessionId)
    end.

%% The last notice of the row under Key, without copying the rest of the row.
announced(Key) ->
    try ets:lookup_element(?OWNERS, Key, 4, gone)
    catch error:badarg -> gone
    end.

restarting_row(Key, SessionId) ->
    case owner_row(Key) of
        {ok, #{announced := A, pid := Owner, args := #{agent_id := AgentId} = Args}}
          when A =:= disconnected; A =:= connected ->
            Restarting = A =:= disconnected orelse not owner_alive(Owner),
            case {Restarting, yuzu_gw_registry:lookup_local_session(AgentId)} of
                {false, _}                                     -> error;
                {true, {ok, {_Pid, Other}}} when Other =/= SessionId -> error;
                {true, _} -> {ok, maps:get(conn_key, Args, undefined)}
            end;
        _ ->
            error
    end.

%%--------------------------------------------------------------------
%% supervisor callback
%%--------------------------------------------------------------------

init([]) ->
    %% Off the heap: a garbage collection of this process then does not copy
    %% the queued messages, however many there are (see the module doc).
    process_flag(message_queue_data, off_heap),
    ok = ensure_owner_table(),
    SupFlags = #{
        strategy  => simple_one_for_one,
        intensity => yuzu_gw_env:env_int(agent_restart_intensity, ?DEFAULT_INTENSITY,
                                         1, 1000000),
        period    => yuzu_gw_env:env_int(agent_restart_period_s, ?DEFAULT_PERIOD_S, 1, 3600)
    },

    ChildSpec = #{
        id       => agent,
        %% start_owner/1 returns the pid without waiting for the child's
        %% init/1; see its doc and this module's.
        start    => {yuzu_gw_agent, start_owner, []},
        restart  => transient,
        shutdown => 5000,
        type     => worker
    },

    {ok, {SupFlags, [ChildSpec]}}.

%%--------------------------------------------------------------------
%% Internal
%%--------------------------------------------------------------------

-ifdef(TEST).
owner_insert(Key, Args) ->
    insert_row(Key, slim_args(Args)).
-endif.

%% The row of already slimmed start arguments (slim_args/1).
insert_row(Key, Slim) ->
    try ets:insert_new(?OWNERS, {Key, Slim, undefined, none, [], undefined, undefined}) of
        true -> ok
    catch
        error:badarg -> {error, agent_sup_unavailable}
    end.

owner_alive(Pid) when is_pid(Pid) -> is_process_alive(Pid);
owner_alive(_NoPid)                -> false.

index_session(SessionId, Key) when is_binary(SessionId), SessionId =/= <<>> ->
    try ets:insert(?OWNERS, {{session, SessionId}, Key})
    catch error:badarg -> false
    end;
index_session(_SessionId, _Key) ->
    false.

session_of(Args) ->
    maps:get(session_id, Args, undefined).

position(home)         -> 3;
position(announced)    -> 4;
position(restarts)     -> 5;
position(pid)          -> 6;
position(connected_at) -> 7.

%% The agent info is the RegisterRequest's own `info' for every agent the
%% Subscribe handler starts: kept once, not twice.
slim_args(#{agent_info := Info, register_req := #{info := Info}} = Args) ->
    (maps:remove(agent_info, Args))#{agent_info_from_req => true};
slim_args(Args) ->
    Args.

restore_args(#{agent_info_from_req := true, register_req := #{info := Info}} = Args) ->
    (maps:remove(agent_info_from_req, Args))#{agent_info => Info};
restore_args(Args) ->
    Args.

%% A row with a stream home belongs to an owner that ran; at this point none of
%% them runs (a supervisor ends all its children before it exits), so each gets
%% a restarted owner. A row without one was written by a start_agent/1,2 whose
%% child never started; that caller removes it.
resume_orphans(Sup) ->
    Orphans = try ets:select(?OWNERS, [{{'$1', '_', '$2', '_', '_', '_', '_'},
                                        [{'=/=', '$2', undefined}], ['$1']}])
              catch error:badarg -> []
              end,
    case Orphans of
        [] ->
            ok;
        _ ->
            logger:warning("Agent supervisor started with ~b owner(s) left by its predecessor; "
                           "restarting them to end or recover their sessions",
                           [length(Orphans)]),
            [supervisor:start_child(Sup, [#{owner_key => Key}]) || Key <- Orphans],
            ok
    end.
