%%%-------------------------------------------------------------------
%%% @doc gen_statem: one Erlang process per connected agent.
%%%
%%% States:
%%%   registering  → the first event after init/1: the registry call
%%%   recovering   → the first event of a RESTARTED owner (see below)
%%%   connecting   → waiting for the subscribe handler to supply its pid
%%%   streaming    → bidi stream active; commands routed via stream_pid
%%%   disconnected → cleanup, deregister, terminate
%%%
%%% Registration runs after init/1 has returned, never inside it. There is one
%%% agent supervisor per gateway and `supervisor:start_child' returns only when
%%% init/1 does, so a registry call (30 s timeout) made in init/1 held every
%%% other agent's start_child, and the supervisor's handling of child exits,
%%% for as long as the registry took: in a reconnect storm the storm was
%%% serialised through the supervisor. start_owner/1 (the supervisor's
%%% start function) returns as soon as the process exists, before init/1 has
%%% run (start_link_async/1, for direct callers, after it). A caller that needs
%%% the outcome (the Subscribe handler, through yuzu_gw_agent_sup:start_agent/2,
%%% and start_link/1) passes an alias in `registered_ack' and waits for it in
%%% await_registration/2, in its OWN process.
%%%
%%% A refused registration (session_limit, registry_unavailable) is answered on
%%% the alias and the process stops with reason `normal': it has done nothing
%%% that needs undoing, and a storm of refusals must not write a crash report
%%% each, nor count against the agent supervisor's restart intensity (its
%%% children are `transient': only an abnormal exit is restarted).
%%%
%%% == A restarted owner (OWNER-RESTART, #5695) ==
%%%
%%% An owner started by yuzu_gw_agent_sup has a row in the owner table (see
%%% that module) holding its session, its stream, its RegisterRequest, the
%%% stream_home_id it minted and the last stream-status notice it sent. When it
%%% dies abnormally (an exception, a kill) the supervisor restarts it with the
%%% same row key, and the new process starts in `recovering':
%%%   1. If the predecessor's last notice was CONNECTED, it sends the
%%%      DISCONNECTED for that session with the predecessor's stream_home_id
%%%      (the server matches a DISCONNECTED to the placement by it), unless an
%%%      earlier restart already did. An exception also runs the dying owner's
%%%      terminate/3, which only answers its pending commands' waiters: one
%%%      process sends the notice, never two. A kill runs nothing, which is why
%%%      the notice is the successor's job.
%%%   2. Budget: at most ?MAX_RESTARTS restarts in ?RESTART_WINDOW_MS. Past it
%%%      the owner gives up: it closes the agent's stream (the agent reconnects
%%%      by itself) and ends `normal', which the supervisor does not restart.
%%%   3. Recovery, each step a condition of the next; any failure closes the
%%%      stream and ends `normal' after the DISCONNECTED (outcome
%%%      disconnected_only):
%%%      - the agent is not routed to another live process (a newer
%%%        registration of the agent superseded the session);
%%%      - the Subscribe stream re-attaches: the stream process monitors its
%%%        owner and, after an abnormal owner exit, waits a few seconds for a
%%%        re-attach naming the dead owner (yuzu_gw_agent_service);
%%%      - the DISCONNECTED is settled upstream (yuzu_gw_upstream:
%%%        notify_settled/4): the next step presents the same session to the
%%%        server again, which must not see the DISCONNECTED after it;
%%%      - the registry takes the session again, refusing if a live process
%%%        holds the agent (yuzu_gw_registry:recover_agent/7);
%%%      - the server adopts the session again (yuzu_gw_upstream:
%%%        reregister_session/3, a ProxyRegister presenting the session id, as
%%%        a registration replay does).
%%%      Then it announces CONNECTED for the same session with the SAME
%%%      stream_home_id (never a new one: the server rejects a CONNECTED for a
%%%      known session at a different home, gateway_route_store.hpp's standing
%%%      invariant) and streams as before. Commands in flight at the crash are
%%%      lost with the predecessor: an exception answers their waiters
%%%      agent_disconnected; after a kill the router's fan-out timeout ends
%%%      them.
%%% Supervised owners trap exits, so a supervisor shutdown (planned stop, or
%%% the agent supervisor escalating) runs terminate/3 and sends each session's
%%% DISCONNECTED. An owner started directly (start_link/1, tests) has no row,
%%% does not trap exits and is never restarted: an abnormal exit cleans up in
%%% terminate/3 as before.
%%%
%%% The subscribe handler process (yuzu_gw_agent_service:stream_loop/3)
%%% owns the gRPC server stream and forwards data here as messages:
%%%   {stream_data, Frame}  — CommandResponse from agent
%%%   stream_closed         — agent disconnected (stream ended)
%%%   stream_error          — stream error (treated as disconnect)
%%%
%%% To send a command to the agent, we send {send_command, Cmd} to the
%%% stream_pid (the subscribe handler process), which calls
%%% yuzu_grpc_stream:send(State, Cmd) to write it to the HTTP/2 stream.
%%%
%%% The agent process monitors stream_pid so that if the stream handler
%%% crashes without sending stream_closed, we still transition to
%%% disconnected and clean up.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_agent).
-behaviour(gen_statem).

-include("yuzu_grpc_client.hrl").

%% API
-export([start_link/1,
         start_link_async/1,
         start_owner/1,
         enter_owner/1,
         await_registration/2,
         dispatch/3,
         get_info/1,
         disconnect/1,
         reannounce/2,
         guardian_signal/5,
         guardian_ack/2]).

%% gen_statem callbacks
-export([callback_mode/0, init/1, terminate/3, code_change/4, format_status/1]).
-export([registering/3, recovering/3, connecting/3, streaming/3, disconnected/3]).

-ifdef(TEST).
-export([hostname_of/1]).
-endif.

%% How long a caller of await_registration/2 waits. The agent's registry call
%% gives up after 30 s (yuzu_gw_registry:register_agent/7) and the agent then
%% answers, so this is only reached by an agent that cannot run at all.
-define(REGISTRATION_WAIT_MS, 35000).

%% OWNER-RESTART (#5695). The restart budget of one owner: a restarted owner
%% that finds this many restarts already inside the window gives up.
-define(MAX_RESTARTS, 3).
-type waiter() :: {pid(), reference()}.
-define(RESTART_WINDOW_MS, 60000).
%% How long a restarted owner waits for its stream to answer the re-attach (the
%% stream waits 5 s for one, see yuzu_gw_agent_service), for the predecessor's
%% DISCONNECTED to be settled upstream, and for the server to adopt the session.
-define(REATTACH_WAIT_MS, 2000).
-define(SETTLE_WAIT_MS, 10000).
-define(REREGISTER_MS, 10000).
%% Waiters one pending command id may hold (see streaming/3's dispatch
%% clause). The server's command outbox re-drives a stable command id, for
%% example after a failover; each re-drive arrives as a new fan-out and joins
%% the waiters of the command already running. Past this many live waiters a
%% further dispatch of the id is refused (`duplicate_command_id'), which the
%% server stores as undetermined, never as the device's answer.
-define(MAX_WAITERS_PER_COMMAND, 8).
%% An agent that answered a replay `busy' is not asked again for the agent's replay floor
%% (yuzu_gw_guardian_constants:replay_floor_ms/0); a replay that reached a session that was not
%% streaming, for this long (row 9).
-define(BUSY_RETRY_MS, yuzu_gw_guardian_constants:replay_floor_ms()).
-define(NOT_STREAMING_RETRY_MS, 5000).

-record(data, {
    agent_id    :: binary(),
    session_id  :: binary() | undefined,
    stream_pid  :: pid() | undefined,     %% subscribe handler process
    stream_mon  :: reference() | undefined, %% monitor ref for stream_pid
    %% The agent's hostname. It replaces the whole AgentInfo the field used to
    %% hold (about 26 KiB for an agent with 69 plugins, measured
    %% 2026-10-26): this process reads only the hostname of it (registry
    %% row, re-register, get_info), and the owner table keeps the start
    %% arguments for a restart. A supervised owner holds no AgentInfo at all
    %% once it has registered, because drop_request/1 empties register_req; an
    %% owner started directly (no owner_key) keeps the request, and so its
    %% AgentInfo, in register_req. The tuple position is unchanged, so the
    %% code_change/4 clause for a record from before the owner kept the
    %% hostname alone finds the old AgentInfo map here.
    %% (stream_pid's position does not depend on this: it precedes the field.)
    hostname    :: binary(),
    %% The verbatim RegisterRequest. An owner started directly keeps it for the
    %% upstream-reconnect replay; a supervised owner holds it only until it has
    %% registered (drop_request/1), its owner-table row holds the copy.
    register_req :: map(),
    plugins     :: [binary()],
    %% command_id => {waiters, dispatched_at, plugin}. Waiters are the
    %% {reply_to, fanout_ref} of every fan-out waiting for this command, the
    %% first dispatch first: each gets every answer frame from the moment it
    %% joined and one fanout_terminal (see streaming/3's dispatch clause). The
    %% plugin is the one the command was dispatched for: a CommandResponse
    %% carries `plugin' only on the Guardian side channel, so a reply cannot
    %% label the duration histogram itself (it decodes as <<>>).
    pending     :: #{binary() => {[waiter()], integer(), term()}},
    connected_at :: integer() | undefined,
    peer_addr   :: binary(),
    %% Opaque random id minted ONCE per session placement (HA WS-4, #4324) by
    %% the session's first owner, and reused unchanged by an owner restarted
    %% after a crash (OWNER-RESTART: the server rejects a CONNECTED for a known
    %% session at a different home) — stamped on every CONNECTED and
    %% DISCONNECTED StreamStatusNotification for the session, so the server can
    %% fence a stale DISCONNECTED from a torn-down placement against a newer
    %% re-home reusing the same session id. NOT a counter — must stay
    %% collision-safe across gateway nodes and mixed-version clusters.
    stream_home_id :: binary(),
    %% The key of this owner's row in the owner table (yuzu_gw_agent_sup), or
    %% undefined for an owner started without the supervisor (start_link/1).
    owner_key = undefined :: reference() | undefined,
    %% The id of the last hold this session wrote to the stream (COD-05), or undefined. A
    %% replay is written only after the hold of the row it belongs to, so a hold whose cast
    %% from another process is still on its way (it is then fenced out: the row is `asked',
    %% not `owed') cannot come after the replay it should precede.
    hold_id_sent = undefined :: binary() | undefined
}).

%%%===================================================================
%%% API
%%%===================================================================

%% @doc Start an agent process and return once its registration is decided:
%% `{ok, Pid}' with the agent in the routing table, or `{error, Reason}' for a
%% refused one (session_limit, registry_unavailable), the process then gone.
%% The wait is in the caller; for direct callers and tests. The supervisor uses
%% start_owner/1.
-spec start_link(map()) -> {ok, pid()} | {error, term()}.
start_link(Args) ->
    Alias = alias([reply]),
    case start_link_async(Args#{registered_ack => Alias}) of
        {ok, Pid} ->
            await_registration(Pid, Alias);
        Error ->
            unalias(Alias),
            Error
    end.

%% @doc Start an agent process and return as soon as its init/1 has returned;
%% the registration is its first event. For start_link/1 (the agent
%% supervisor's start function is start_owner/1, which does not wait for
%% init/1 either). With `registered_ack => Alias' in Args the outcome is sent
%% to Alias (see await_registration/2).
-spec start_link_async(map()) -> {ok, pid()} | {error, term()}.
start_link_async(Args) ->
    gen_statem:start_link(?MODULE, Args, []).

%% @doc The agent supervisor's start function: spawn the owner linked to the
%% caller (the supervisor) and return its pid at once, WITHOUT waiting for
%% init/1.
%%
%% gen_statem:start_link/3 makes the supervisor wait for the child's `ack'
%% in proc_lib:sync_start/2, a receive that matches on the child's pid and so
%% reads past every message already in the supervisor's mailbox; when the
%% child is gone by then, demonitor(Ref, [flush]) reads past them a second
%% time. One start therefore costs time in proportion to the supervisor's
%% backlog, and a backlogged supervisor starts owners more slowly the further
%% behind it is (see yuzu_gw_agent_sup's module doc).
%% Nothing is gained by the wait: init/1 of a supervised owner never fails
%% (see init/1) and does no work the supervisor depends on, and the caller of
%% yuzu_gw_agent_sup:start_agent/1,2 waits for the registration, not for init/1
%% (await_registration/2).
%%
%% Supervision is unchanged: the process is linked to the supervisor before
%% this returns and is the child the supervisor records, so no owner runs
%% unsupervised; it traps exits in init/1 and gen_statem reads the supervisor
%% as its parent from proc_lib's `$ancestors', so a supervisor shutdown runs
%% terminate/3 as before. An exception in init/1, which start_link turned into
%% a failed start, is now the exit of a running child: a crash report, and a
%% restart counted against the supervisor's intensity.
%%
%% Start is what init/1 takes: `#{owner_key => Key, ...}' from
%% yuzu_gw_agent_sup:start_agent/1,2 (and from the supervisor for a restart), or
%% an agent's arguments directly (a caller of supervisor:start_child with no
%% owner row: such an agent is not recovered after a crash).
-spec start_owner(map()) -> {ok, pid()}.
start_owner(Start) when is_map(Start) ->
    {ok, proc_lib:spawn_link(?MODULE, enter_owner, [Start])}.

%% @private The body of a supervised owner (start_owner/1).
-spec enter_owner(map()) -> no_return().
enter_owner(Start) ->
    %% The initial call a gen_statem started with start_link reports
    %% (proc_lib:translate_initial_call/1 and the proc_lib crash report read
    %% this key): yuzu_gw_crash_redact recognises an unnamed agent process by
    %% it, so it must not change with the way the process is started.
    put('$initial_call', {?MODULE, init, 1}),
    {ok, State, Data, Actions} = init(Start),
    gen_statem:enter_loop(?MODULE, [], State, Data, Actions).

%% @doc Wait, in the calling process, for the registration outcome of Pid,
%% started with `registered_ack => Alias' (an alias the caller made with
%% `alias([reply])'). `{ok, Owner}' names the process that registered: Pid,
%% or the successor the supervisor started under the same arguments when Pid
%% ended before it had claimed its row (the acknowledgement carries its
%% sender, so the caller is never handed a process that did not register).
%% The caller is seldom handed a successor, though: Pid's 'DOWN' usually
%% reaches it before the supervisor has restarted Pid, and it then answers
%% `{error, registry_unavailable}' and its caller removes the row if no owner
%% has claimed it (yuzu_gw_agent_sup:start_agent/2, drop_unstarted/1). A
%% successor that has claimed the row by then goes on: it registers the
%% session if the stream's handler is still alive at that moment, and ends it
%% when the stream ends (a CONNECTED and then a DISCONNECTED upstream; the
%% final state is correct).
%% `{error, session_limit | registry_unavailable}' as the
%% registry answered; `{error, registry_unavailable}' too when the agent does
%% not answer in time (it is then told to disconnect, which it does once its
%% registry call returns) or dies first. Fixed reasons only: a crash reason
%% could carry the stored RegisterRequest.
-spec await_registration(pid(), reference()) -> {ok, pid()} | {error, term()}.
await_registration(Pid, Alias) ->
    MRef = monitor(process, Pid),
    receive
        {Alias, {registered, Owner}} when is_pid(Owner) ->
            demonitor(MRef, [flush]),
            {ok, Owner};
        {Alias, {refused, Reason}} ->
            %% The process stops right after answering; return once it is gone.
            receive {'DOWN', MRef, process, Pid, _} -> ok
            after 5000 -> demonitor(MRef, [flush])
            end,
            {error, Reason};
        {'DOWN', MRef, process, Pid, _} ->
            unalias(Alias),
            {error, registry_unavailable}
    after ?REGISTRATION_WAIT_MS ->
        unalias(Alias),
        demonitor(MRef, [flush]),
        disconnect(Pid),
        {error, registry_unavailable}
    end.

%% @doc Dispatch a command to this agent. Called by the router.
-spec dispatch(pid(), map(), {pid(), reference()}) -> ok.
dispatch(Pid, CommandReq, ReplyTo) ->
    gen_statem:cast(Pid, {dispatch, CommandReq, ReplyTo}).

%% @doc Get agent info (synchronous, for dashboard queries).
-spec get_info(pid()) -> {ok, map()} | {error, term()}.
get_info(Pid) ->
    gen_statem:call(Pid, get_info, 5000).

%% @doc Request graceful disconnect.
-spec disconnect(pid()) -> ok.
disconnect(Pid) ->
    gen_statem:cast(Pid, disconnect).

%% @doc HA WS-4 4.4 (`#4246` #6): tell this agent process its upstream
%% `ProxyRegister` replay was ADOPTED under `SessionId` (the server
%% published S, never a fresh mint) — so this process should RE-SEND its
%% own CONNECTED notification, republishing `gateway_node`/
%% `wire_capabilities`/`stream_home_id` through the existing, session-
%% guarded `NotifyStreamStatus` -> `set_gateway_route` path. This is the
%% mechanism that converges the server's in-memory placement after
%% `ProxyRegister` where it installs a brand-new `AgentSession` and wipes
%% that trio (a reclaim, a re-enrol or a replica that did not hold the
%% session; a replay of a live session the replica already holds is a
%% no-op there that keeps it — see gateway_service_impl.cpp's ProxyRegister) —
%% NOT a new state or a second `CONNECTED` for a DIFFERENT home; the
%% `streaming` clause below only acts when `SessionId` still matches this
%% process's OWN session, so a superseded/dead process ignores it (a cast
%% to a dead pid is silently dropped by the runtime; a cast to a pid that
%% has since moved on to a DIFFERENT session is dropped by the match
%% guard below), and it always resends the SAME `stream_home_id` this
%% process already holds — never a new one — so the standing invariant
%% against a same-session `CONNECTED(S, home2)` (gateway_route_store.hpp's
%% FORWARD NOTE) is not violated.
-spec reannounce(pid(), binary()) -> ok.
reannounce(Pid, SessionId) ->
    gen_statem:cast(Pid, {upstream_reannounced, SessionId}).

%% @doc Tell the agent AgentId, if this node holds a live session for it, to `hold' or
%% to `replay' its Guardian reports (#10803; see yuzu_gw_guardian_signal). Fire and
%% forget: `ok' means the session process was handed the request, not that the command
%% was written (a session that is not streaming drops it and counts it) or that the
%% agent heard it (the down channel has no acknowledgement and drops a command under
%% backpressure, which is why the caller sends again). `Resent' is true for a signal
%% the caller has sent before, for the counter only. The signal is one of the two atoms;
%% any other value does not match. Id is the signal's command id, minted by the writer of the
%% owed row before it stored it (a gateway id, yuzu_gw_guardian_signal:new_id/0), so the reply
%% to it names the row. RowSession is the session id of the owed row the signal
%% is for (`undefined' when the row names none): the session that receives it writes
%% nothing and deletes that row when it is not that session (#10803), so a
%% signal for an old session never reaches the agent of a newer one.
-spec guardian_signal(binary(), yuzu_gw_guardian_signal:signal(), binary(), boolean(), term()) ->
    ok | {error, no_session}.
guardian_signal(AgentId, Signal, Id, Resent, RowSession)
  when Signal =:= hold orelse Signal =:= replay, is_binary(Id), is_boolean(Resent) ->
    case yuzu_gw_registry:lookup_local_session(AgentId) of
        {ok, {Pid, _SessionId}} ->
            gen_statem:cast(Pid, {guardian_signal, Signal, Id, Resent, RowSession});
        _NoSession ->
            telemetry:execute([yuzu, gw, guardian, signal_not_sent], #{count => 1},
                              #{reason => no_session}),
            {error, no_session}
    end.

%% @doc Tell the agent AgentId, if this node holds a live session for it, that the reports
%% with these refs are settled (yuzu_gw_guardian_signal). Fire and forget, like a signal:
%% a session that is not streaming drops it, and the stream relay may drop a command under
%% backpressure; the agent then keeps its copy and resends it. A ref with no session is
%% counted dropped here.
-spec guardian_ack(binary(), [binary(), ...]) -> ok | {error, no_session}.
guardian_ack(AgentId, Refs) ->
    case yuzu_gw_registry:lookup_local_session(AgentId) of
        {ok, {Pid, _SessionId}} ->
            gen_statem:cast(Pid, {guardian_ack, Refs});
        _NoSession ->
            acks_dropped(Refs, no_session),
            {error, no_session}
    end.

acks_dropped(Refs, Reason) ->
    telemetry:execute([yuzu, gw, guardian, acks_dropped], #{count => length(Refs)},
                      #{reason => Reason}).

%%%===================================================================
%%% gen_statem callbacks
%%%===================================================================

callback_mode() -> [state_functions, state_enter].

init(#{owner_key := Key} = Start) ->
    %% Started by yuzu_gw_agent_sup: the arguments are in the owner table. A
    %% first start mints the stream home; a row that has one belongs to a
    %% predecessor that died, and this process recovers it. Never fails: a
    %% restart whose start failed would count against the supervisor again.
    process_flag(trap_exit, true),
    case yuzu_gw_agent_sup:owner_row(Key) of
        {ok, #{home := undefined, args := Args}} ->
            Home = mint_stream_home(),
            %% The claim and the removal of a row nobody started
            %% (yuzu_gw_agent_sup:drop_unstarted/2) cannot both succeed. A row
            %% that went between the read above and the claim is as no row:
            %% this process must not register a session it holds no row for.
            case yuzu_gw_agent_sup:owner_claim(Key, Home) of
                true ->
                    init_owner(Args#{registered_ack =>
                                         maps:get(registered_ack, Start, undefined)},
                               Key, Home);
                false ->
                    start_given_up(Key)
            end;
        {ok, #{pid := Predecessor}} ->
            %% The row keeps naming the predecessor until recover/3 takes it
            %% over (in one row update with the announced state): until then
            %% the stream still delivers to the predecessor, and heartbeat
            %% admission reads a dead owner as "being restarted".
            {ok, recovering, {recover, Key, Predecessor}, [{next_event, internal, recover}]};
        none ->
            start_given_up(Key)
    end;
init(Args) ->
    init_owner(Args, undefined, mint_stream_home()).

%% No row to start from: the start was given up before this process ran. Its
%% record was swept (old, and the Subscribe handler that asked for it dead:
%% yuzu_gw_owner_admission) and took the row with it, or the handler dropped
%% the row itself when it stopped waiting. Counted as the stale
%% start it is, like the one found in registering/3 (the same start, had the
%% sweep not come first). The process then ends through `recovering', which
%% finds no row; terminate/3 removes what is left under the key.
start_given_up(Key) ->
    telemetry:execute([yuzu, gw, agent, stale_start], #{count => 1}, #{}),
    {ok, recovering, {recover, Key, undefined}, [{next_event, internal, recover}]}.

%% Opaque per-process-instance id (HA WS-4, #4324): minted once per session's
%% first owner, never regenerated (a restarted owner reuses it), and stamped on
%% the CONNECTED and DISCONNECTED notifications. A CSPRNG value, not a counter
%% — erlang:unique_integer/1 was rejected as per-BEAM-node and therefore
%% collision-prone across gateway cluster nodes.
mint_stream_home() ->
    string:lowercase(binary:encode_hex(crypto:strong_rand_bytes(16))).

init_owner(#{agent_id := AgentId, agent_info := AgentInfo,
             stream_pid := StreamPid, peer_addr := PeerAddr} = Args, OwnerKey, StreamHomeId) ->
    SessionId = maps:get(session_id, Args, undefined),
    Plugins = extract_plugin_names(AgentInfo),
    Hostname = hostname_of(AgentInfo),
    %% Verbatim RegisterRequest, threaded from the subscribe handler.
    %% Defaulted so an agent started without it (older callers, tests)
    %% still works — replay just skips agents whose req is empty.
    RegisterReq = maps:get(register_req, Args, #{}),
    %% Connection key of the Subscribe stream that created this session
    %% (yuzu_gw_conn). Defaulted so a caller without one still starts; such
    %% a session is held but admits no heartbeat.
    ConnKey = maps:get(conn_key, Args, undefined),

    %% Monitor the stream handler process.
    StreamMon = case StreamPid of
        undefined -> undefined;
        _         -> monitor(process, StreamPid)
    end,

    Data = #data{
        agent_id    = AgentId,
        session_id  = SessionId,
        stream_pid  = StreamPid,
        stream_mon  = StreamMon,
        hostname    = Hostname,
        register_req = RegisterReq,
        plugins     = Plugins,
        pending     = #{},
        connected_at = erlang:system_time(millisecond),
        peer_addr   = PeerAddr,
        stream_home_id = StreamHomeId,
        owner_key   = OwnerKey
    },

    %% Registration is the first event, run once init/1 has returned and the
    %% supervisor is free (see the module doc). The connection key and the
    %% caller's alias ride in the event, not in the data.
    Ack = maps:get(registered_ack, Args, undefined),
    {ok, registering, Data, [{next_event, internal, {register, ConnKey, Ack}}]}.

%%--------------------------------------------------------------------
%% State: registering — the registry call, then connecting or streaming
%%--------------------------------------------------------------------

registering(enter, _OldState, _Data) ->
    keep_state_and_data;

registering(internal, {register, ConnKey, Ack}, #data{stream_pid = StreamPid} = Data) ->
    %% A start request can wait in the supervisor's mailbox longer than the
    %% agent waits for anything: its connection closes, the Subscribe handler
    %% that asked for this owner dies with it, and the agent registers again.
    %% Registering now would put a session nobody holds in the routing table
    %% (taking the agent's place there from a newer registration if one ran
    %% ahead), announce CONNECTED and then DISCONNECTED upstream, and make the
    %% registry and the server work for a stream that is gone. So an owner
    %% whose stream handler is already dead ends here, having registered
    %% nothing: `normal', which the supervisor does not restart, and
    %% terminate/3 removes the row. (A stream that dies after this check is
    %% found by its monitor, as before.)
    case is_pid(StreamPid) andalso node(StreamPid) =:= node()
         andalso not is_process_alive(StreamPid) of
        true ->
            telemetry:execute([yuzu, gw, agent, stale_start], #{count => 1}, #{}),
            ack(Ack, {refused, stream_gone}),
            {stop, normal};
        false ->
            register_first(ConnKey, Ack, Data)
    end;

registering(cast, {guardian_ack, Refs}, _Data) ->
    acks_dropped(Refs, not_streaming),
    keep_state_and_data;

registering(cast, {guardian_signal, Signal, Id, _Resent, _RowSession}, Data) ->
    %% Not streaming yet: a signal is dropped, never postponed (the caller sends again).
    signal_not_sent(Data, Signal, Id),
    keep_state_and_data;

registering(_EventType, _Event, _Data) ->
    %% Unreachable in practice (the registration is the first event, and the
    %% registry call runs inside it); anything else waits for its outcome.
    {keep_state_and_data, [postpone]}.

register_first(ConnKey, Ack,
               #data{agent_id = AgentId, session_id = SessionId, hostname = Hostname,
                     plugins = Plugins} = Data) ->
    %% Register in the routing table, with what yuzu_gw_upstream needs to
    %% re-proxy the RegisterRequest when the upstream connection
    %% re-establishes (replay_ref/1).
    case yuzu_gw_registry:register_agent(AgentId, self(), SessionId, Plugins,
                                         Hostname, replay_ref(Data), ConnKey) of
        ok ->
            %% The cross-node lookup group, joined here and not by the registry
            %% (yuzu_gw_registry's module doc).
            ok = yuzu_gw_registry:join_agent_group(AgentId),
            %% A new session is a reconnect: an agent build that keeps its own copy resends it
            %% when its stream starts (the agent half of this work), so a row left by an earlier session of it
            %% (this node still owed it a replay) has no use (#10803). Only while the registry
            %% still names this session: a newer session of the agent may have registered and
            %% marked its own row since the answer above.
            drop_owed_row(AgentId),
            %% Recorded before the notice is cast: a successor of an owner
            %% killed in between sends a DISCONNECTED, never leaves a session
            %% the server thinks is connected.
            ok = yuzu_gw_agent_sup:owner_set(Data#data.owner_key,
                                             [{announced, connected},
                                              {connected_at, Data#data.connected_at}]),
            Next = announce_connected(Data),
            ack(Ack, {registered, self()}),
            %% The registry holds the session now: the start is no longer in
            %% flight (done here, not only by the caller, which may be gone).
            ok = yuzu_gw_owner_admission:start_done(Data#data.owner_key),
            {next_state, Next, drop_request(Data)};
        {error, Reason} when Reason =:= registry_unavailable; Reason =:= session_limit ->
            %% session_limit: the connection holds its quota of other agents'
            %% sessions (the registry counted and logged it). A fixed reason
            %% either way: it is printed by the Subscribe handler and must not
            %% carry the request. Nothing was registered, so nothing to undo:
            %% stop `normal', which writes no crash report.
            ack(Ack, {refused, Reason}),
            {stop, normal}
    end.

ack(undefined, _Result) -> ok;
ack(Alias, Result)      -> Alias ! {Alias, Result}, ok.

%% Once the agent is in the routing table: tell watchers, telemetry and the
%% server, and name the state to enter.
announce_connected(#data{agent_id = AgentId, session_id = SessionId, peer_addr = PeerAddr,
                         stream_pid = StreamPid, stream_home_id = StreamHomeId}) ->
    %% Notify WatchEvents subscribers.
    notify_watchers(#{agent_id    => AgentId,
                      occurred_at => #{millis_epoch => erlang:system_time(millisecond)},
                      event       => {connected, #{session_id => ensure_binary(SessionId)}}}),

    telemetry:execute([yuzu, gw, agent, connected],
                      #{count => 1},
                      #{agent_id => AgentId, node => node(),
                        session_id => SessionId}),

    logger:info("Agent ~s connected from ~s",
                [yuzu_gw_env:log_text(AgentId), yuzu_gw_env:log_text(PeerAddr)]),

    %% Notify C++ server about the stream connection.
    yuzu_gw_upstream:notify_stream_status(AgentId, SessionId, connected, PeerAddr,
                                           StreamHomeId),

    case StreamPid of
        undefined -> connecting;
        _         -> streaming
    end.

%%--------------------------------------------------------------------
%% State: recovering — a restarted owner (OWNER-RESTART, see the module doc)
%%--------------------------------------------------------------------

recovering(enter, _OldState, _Data) ->
    keep_state_and_data;

recovering(internal, recover, {recover, Key, Predecessor}) ->
    case yuzu_gw_agent_sup:owner_row(Key) of
        {ok, Row} -> recover(Key, Predecessor, Row);
        none      -> {stop, normal}
    end;

recovering(cast, {guardian_ack, Refs}, _Data) ->
    acks_dropped(Refs, not_streaming),
    keep_state_and_data;

recovering(cast, {guardian_signal, _Signal, _Id, _Resent, _RowSession}, _Data) ->
    %% (No agent id is known here, so a replay's ask is not released: its timeout does that.)
    signal_not_sent(),
    keep_state_and_data;

recovering(_EventType, _Event, _Data) ->
    %% Unreachable in practice (recover is the first event and decides the
    %% next state); anything else waits for it.
    {keep_state_and_data, [postpone]}.

recover(Key, Predecessor, #{args := Args, home := Home, announced := Announced,
                            restarts := Restarts0, connected_at := ConnectedAt}) ->
    Now = erlang:monotonic_time(millisecond),
    Restarts = [T || T <- Restarts0, Now - T < ?RESTART_WINDOW_MS] ++ [Now],
    Data = restored_data(Args, Key, Home, ConnectedAt),
    %% One row update: this process becomes the row's owner and, if the
    %% predecessor's last notice was CONNECTED, the row says DISCONNECTED
    %% (cast next). Heartbeat admission (yuzu_gw_agent_sup:held_session/1)
    %% admits a session whose row names a dead owner or is `disconnected'
    %% (being recovered), so the agent's heartbeats are admitted throughout.
    SendDisconnected = Announced =:= connected orelse Announced =:= ending,
    ok = yuzu_gw_agent_sup:owner_set(
           Key, [{restarts, Restarts}, {pid, self()}]
                ++ [{announced, disconnected} || SendDisconnected]),
    SendDisconnected andalso announce_disconnected(Data, owner_crashed),
    if
        Announced =:= none; Announced =:= ending ->
            %% Never announced (it died registering; its caller has answered the
            %% agent), or it was ending the session anyway.
            give_up(Data, disconnected_only, not_announced);
        length(Restarts) > ?MAX_RESTARTS ->
            give_up(Data, gave_up, restart_budget);
        true ->
            try_recover(Predecessor, Data)
    end.

try_recover(Predecessor, #data{agent_id = AgentId, stream_pid = StreamPid} = Data) ->
    maybe
        ok ?= not_superseded(AgentId),
        {ok, Mon} ?= reattach(StreamPid, Predecessor),
        ok ?= await_settled(Data),
        ok ?= register_again(Data),
        ok ?= present_again(Data),
        Recovered = drop_request(Data#data{stream_mon = Mon,
                                           connected_at = erlang:system_time(millisecond)}),
        ok = yuzu_gw_agent_sup:owner_set(Recovered#data.owner_key,
                                         [{announced, connected},
                                          {connected_at, Recovered#data.connected_at}]),
        Next = announce_connected(Recovered),
        emit_owner_restart(AgentId, recovered, none),
        logger:info("Agent ~s: owner process restarted; session recovered on the same stream",
                    [yuzu_gw_env:log_text(AgentId)]),
        {next_state, Next, Recovered}
    else
        {error, reattach_refused} ->
            give_up(Data#data{stream_pid = undefined}, disconnected_only, reattach_refused);
        {error, Why} ->
            give_up(Data, disconnected_only, Why)
    end.

%% A supervised owner's RegisterRequest is kept once, in its owner-table row
%% (restart and replay both read it there, see replay_ref/1): the process does
%% not keep another copy (it was about 27 KiB for an agent with 69 plugins,
%% measured 2026-10-26, before the agent's attested certificate was added to
%% it: about 1 to 2 KB more when the agent presents a client certificate). An
%% owner started directly keeps it.
drop_request(#data{owner_key = undefined} = Data) -> Data;
drop_request(Data)                                -> Data#data{register_req = #{}}.

%% What the registry row keeps for the registration replay. A supervised
%% owner's request is already in its owner-table row, so the registry keeps
%% that row's key and the replay reads the request from the row
%% (yuzu_gw_registry:entries_for_sessions/1): one stored copy, not two. An
%% owner started directly (start_link/1) has no row and hands the request
%% over itself. Both go when the gateway stops storing the request for
%% replay at all (the ids-only replay, ADR-0073, slice 7b).
replay_ref(#data{owner_key = undefined, register_req = Req}) -> Req;
replay_ref(#data{owner_key = Key})                          -> {owner, Key}.

%% End a restarted owner for good: undo what recovery did (the registry row,
%% the group), close the stream (the agent reconnects by itself) and stop
%% `normal' (not restarted; terminate/3 removes the row).
give_up(#data{agent_id = AgentId, session_id = SessionId, stream_pid = StreamPid},
        Outcome, Why) ->
    _ = yuzu_gw_registry:leave_agent_group(AgentId),
    yuzu_gw_registry:deregister_agent(AgentId, self(), SessionId),
    clear_owed_row(AgentId, SessionId),
    case StreamPid of
        undefined -> ok;
        _         -> StreamPid ! close_stream
    end,
    emit_owner_restart(AgentId, Outcome, Why),
    case Outcome of
        gave_up ->
            logger:warning("Agent ~s: owner process restarted more than ~b times in ~b s; "
                           "giving up (session ended, the agent reconnects)",
                           [yuzu_gw_env:log_text(AgentId), ?MAX_RESTARTS,
                            ?RESTART_WINDOW_MS div 1000]);
        _ ->
            logger:info("Agent ~s: owner process restarted; session ended (~p)",
                        [yuzu_gw_env:log_text(AgentId), Why])
    end,
    {stop, normal}.

not_superseded(AgentId) ->
    Self = self(),
    case yuzu_gw_registry:lookup_local_session(AgentId) of
        {ok, {Pid, _}} when Pid =/= Self -> {error, superseded};
        _                                -> ok
    end.

%% Ask the stream to deliver to this process from now on. It accepts only a
%% re-attach naming the owner it last delivered to (the dead predecessor).
reattach(undefined, _Predecessor) ->
    {error, stream_gone};
reattach(StreamPid, Predecessor) ->
    Mon = monitor(process, StreamPid),
    Alias = alias([reply]),
    StreamPid ! {yuzu_gw_owner_reattach, Predecessor, self(), Alias},
    receive
        {Alias, reattached} ->
            {ok, Mon};
        {Alias, refused} ->
            demonitor(Mon, [flush]),
            {error, reattach_refused};
        {'DOWN', Mon, process, StreamPid, _} ->
            unalias(Alias),
            {error, stream_gone};
        {'EXIT', _Parent, Reason} ->
            exit(Reason)
    after ?REATTACH_WAIT_MS ->
        unalias(Alias),
        demonitor(Mon, [flush]),
        {error, stream_gone}
    end.

%% Wait until nothing is held or in flight upstream for this session's key:
%% the server must have the DISCONNECTED (or it must be counted lost) before
%% the session is presented again.
await_settled(#data{agent_id = AgentId, session_id = SessionId, stream_home_id = Home}) ->
    Alias = alias([reply]),
    yuzu_gw_upstream:notify_settled(AgentId, SessionId, Home, Alias),
    receive
        {Alias, notify_settled} -> ok;
        {'EXIT', _Parent, Reason} -> exit(Reason)
    after ?SETTLE_WAIT_MS ->
        unalias(Alias),
        {error, notice_pending}
    end.

register_again(#data{agent_id = AgentId, session_id = SessionId, plugins = Plugins,
                     hostname = Hostname} = Data) ->
    case yuzu_gw_registry:recover_agent(AgentId, self(), SessionId, Plugins, Hostname,
                                        replay_ref(Data), conn_key(Data)) of
        ok ->
            ok = yuzu_gw_registry:join_agent_group(AgentId);
        {error, _} = Refused ->
            Refused
    end.

present_again(#data{session_id = SessionId}) when not is_binary(SessionId);
                                                  SessionId =:= <<>> ->
    {error, no_session};
present_again(#data{register_req = Req}) when map_size(Req) =:= 0 ->
    {error, no_stored_request};
present_again(#data{session_id = SessionId, register_req = Req}) ->
    Deadline = erlang:monotonic_time(millisecond) + ?REREGISTER_MS,
    case yuzu_gw_upstream:reregister_session(Req, SessionId, #{deadline => Deadline}) of
        {ok, #{accepted := false}} ->
            {error, server_rejected};
        {ok, Response} when is_map(Response) ->
            case maps:get(session_id, Response, maps:get(<<"session_id">>, Response, SessionId)) of
                SessionId -> ok;
                _Other    -> {error, server_other_session}
            end;
        {ok, _NotAMap} ->
            {error, malformed_response};
        {error, {?GRPC_STATUS_BIN_FAILED_PRECONDITION, _}} ->
            {error, superseded};
        {error, {overloaded, _Ms}} ->
            {error, overloaded};
        {error, Reason} when is_atom(Reason) ->
            {error, Reason};
        {error, _} ->
            {error, server_failed}
    end.

%% The connection key the session was bound to, kept in the owner table's
%% start arguments.
conn_key(#data{owner_key = Key}) ->
    case yuzu_gw_agent_sup:owner_row(Key) of
        {ok, #{args := Args}} -> maps:get(conn_key, Args, undefined);
        none                  -> undefined
    end.

restored_data(#{agent_id := AgentId, agent_info := AgentInfo, peer_addr := PeerAddr} = Args,
              Key, Home, ConnectedAt) ->
    #data{agent_id     = AgentId,
          session_id   = maps:get(session_id, Args, undefined),
          stream_pid   = maps:get(stream_pid, Args, undefined),
          stream_mon   = undefined,
          hostname     = hostname_of(AgentInfo),
          register_req = maps:get(register_req, Args, #{}),
          plugins      = extract_plugin_names(AgentInfo),
          pending      = #{},
          connected_at = ConnectedAt,
          peer_addr    = PeerAddr,
          stream_home_id = Home,
          owner_key    = Key}.

%% The agent id and the reason ride in the metadata for tracing only (the
%% metric is labelled by outcome alone).
emit_owner_restart(AgentId, Outcome, Why) ->
    telemetry:execute([yuzu, gw, agent, owner_restart], #{count => 1},
                      #{outcome => Outcome, agent_id => AgentId, why => Why}).

%%--------------------------------------------------------------------
%% State: connecting — waiting for subscribe handler pid
%%--------------------------------------------------------------------

connecting(enter, _OldState, _Data) ->
    keep_state_and_data;

connecting(cast, {stream_ready, StreamPid}, Data) ->
    Mon = monitor(process, StreamPid),
    {next_state, streaming, Data#data{stream_pid = StreamPid,
                                       stream_mon = Mon,
                                       connected_at = erlang:system_time(millisecond)}};

connecting(cast, {dispatch, _CommandReq, Waiter}, #data{agent_id = AgentId}) ->
    %% Cannot dispatch while still connecting: reject immediately, AND count
    %% the answer as this agent's terminal for the fan-out. Without the
    %% fanout_terminal the router kept waiting for this agent until its
    %% fan-out timeout (300 s by default), holding the whole SendCommand
    %% stream, and the server's forwarding worker for the batch, that long.
    refuse_dispatch(not_connected, Waiter, AgentId),
    keep_state_and_data;

connecting({call, From}, get_info, Data) ->
    {keep_state_and_data, [{reply, From, {ok, format_info(Data, connecting)}}]};

connecting({call, From}, pending_count, _Data) ->
    {keep_state_and_data, [{reply, From, 0}]};

connecting(info, stream_closed, Data) ->
    {next_state, disconnected, Data};

connecting(info, {'DOWN', MonRef, process, _Pid, _Reason},
           #data{stream_mon = MonRef} = Data) ->
    {next_state, disconnected, Data};

connecting(cast, disconnect, Data) ->
    {next_state, disconnected, Data};

connecting(cast, {guardian_ack, Refs}, _Data) ->
    acks_dropped(Refs, not_streaming),
    keep_state_and_data;

connecting(cast, {guardian_signal, Signal, Id, _Resent, _RowSession}, Data) ->
    signal_not_sent(Data, Signal, Id),
    keep_state_and_data;

connecting(info, {yuzu_gw_registry, unrouted, Id}, Data) ->
    leave_if_own(Id, Data);

connecting(cast, {upstream_reannounced, SessionId},
           #data{session_id = SessionId, agent_id = AgentId, peer_addr = PeerAddr,
                stream_home_id = StreamHomeId}) ->
    %% HA WS-4 4.4 review fix (N1): init/1 sends this process's ONLY
    %% CONNECTED before the state machine ever reaches `connecting`
    %% (neither `connecting` nor `stream_ready`'s transition to
    %% `streaming` sends a second one) — so an ADOPT landing in this
    %% narrow window, before Subscribe's stream_pid arrives, must still
    %% re-announce here, or the server's placement (wiped by
    %% `register_agent`) stays unrecovered until this session eventually
    %% disconnects and reconnects. Same payload, same mechanism as the
    %% `streaming` clause below — only the state differs.
    logger:debug("Agent ~s: upstream adopted replay under session ~s — re-announcing "
                "CONNECTED (still connecting) to converge server-side placement",
                [yuzu_gw_env:log_text(AgentId), yuzu_gw_env:log_text(SessionId)]),
    yuzu_gw_upstream:notify_stream_status(AgentId, SessionId, connected, PeerAddr,
                                          StreamHomeId),
    keep_state_and_data;

connecting(cast, {upstream_reannounced, _OtherSessionId}, _Data) ->
    %% A superseded session — same rationale as streaming's own mismatch
    %% clause below.
    keep_state_and_data.

%%--------------------------------------------------------------------
%% State: streaming — the hot path
%%--------------------------------------------------------------------

streaming(enter, _OldState, #data{agent_id = AgentId, session_id = SessionId,
                                  stream_pid = StreamPid} = Data) ->
    %% A row of this agent that names an older session is not this session's to keep (plan
    %% v3 row 15a): an upstream give-up of an old session's entry can land after this
    %% session registered. Compare-delete it, but only while the registry names this session (a
    %% session a newer one superseded may find the live session's row: drop_stale_row/2). Then, if the agent is owed and has not answered
    %% `held', its hold goes now (#10803: this is also the owner restart, the same
    %% session reading the same row, and a session whose first hold was cast before it could
    %% write it).
    drop_row_of_other_session(AgentId, SessionId),
    case is_pid(StreamPid) andalso yuzu_gw_guardian_signal:hold_on_entry(AgentId, SessionId) of
        {send, #{command_id := HoldId} = Command, Resent} ->
            StreamPid ! {send_command, Command},
            telemetry:execute([yuzu, gw, guardian, signal_sent], #{count => 1},
                              #{signal => hold, resent => Resent}),
            {keep_state, Data#data{hold_id_sent = HoldId}};
        _NothingToSend ->
            keep_state_and_data
    end;

streaming(cast, {dispatch, CommandReq, Waiter}, #data{pending = Pending} = Data) ->
    CmdId = command_id_of(CommandReq),
    case maps:find(CmdId, Pending) of
        {ok, {Waiters, DispatchedAt, Plugin}} ->
            %% A command id already pending on this agent: a legitimate
            %% re-drive of the same command (the server's outbox re-sends a
            %% stable command id, for example after a failover, and the
            %% fan-out that first sent it may be gone). The agent is already
            %% running the command, so it is NOT sent again; the new fan-out
            %% JOINS the waiters and gets every later answer frame and its
            %% own fanout_terminal. Frames sent before it joined (RUNNING
            %% output) are not replayed. Refusing it (as this process did)
            %% made the server store a FAILURE as the answer and lost the
            %% real one when the first fan-out was gone; replacing the
            %% waiter (as it did before that) left the first fan-out
            %% without a terminal.
            Live = live_waiters(Waiters),
            case lists:member(Waiter, Live) of
                true ->
                    %% The same fan-out twice: it already waits, and it
                    %% must get exactly one terminal.
                    {keep_state, Data#data{pending = Pending#{CmdId := {Live, DispatchedAt, Plugin}}}};
                false when length(Live) >= ?MAX_WAITERS_PER_COMMAND ->
                    %% Bounded: the server classifies this refusal as
                    %% undetermined (gateway_delivery_failure.hpp).
                    refuse_dispatch(duplicate_command_id, Waiter, Data#data.agent_id),
                    {keep_state, Data#data{pending = Pending#{CmdId := {Live, DispatchedAt, Plugin}}}};
                false ->
                    {keep_state, Data#data{pending = Pending#{CmdId := {Live ++ [Waiter],
                                                                        DispatchedAt, Plugin}}}}
            end;
        error ->
            dispatch_to_stream(CommandReq, Waiter, Data)
    end;

streaming(cast, {guardian_signal, Signal, _Id, _Resent, RowSession},
          #data{stream_pid = StreamPid, agent_id = AgentId, session_id = SessionId})
  when Signal =:= hold orelse Signal =:= replay, is_pid(StreamPid),
       RowSession =/= undefined, RowSession =/= SessionId ->
    %% The signal is for another session's row: write nothing, and delete that row if it is
    %% still that session's (a newer session may have marked its own since) and this session is
    %% the one the registry names (a session that a newer one superseded since the cast is not
    %% the one to say the row is stale: the live session reads it).
    case yuzu_gw_guardian_store:owed(AgentId) of
        #{session := RowSession} = Row ->
            drop_stale_row(AgentId, Row);
        _Other ->
            ok
    end,
    keep_state_and_data;

streaming(cast, {guardian_signal, Signal, Id, Resent, _RowSession},
          #data{stream_pid = StreamPid, agent_id = AgentId} = Data)
  when Signal =:= hold orelse Signal =:= replay, is_pid(StreamPid) ->
    %% The gateway's own command to its agent: built from the closed atom
    %% (yuzu_gw_guardian_signal:command/2), written like any command but with NO pending
    %% entry (nobody waits for a reply: the answer, held, done, busy or a failure, is read by
    %% handle_stream_response/2 by its id and applied to the row by guardian_reply/2; an agent
    %% build that keeps no copy answers "unknown __guard__ action", which ends all asking).
    %%
    %% A signal is a cast from another process (the one that gave the entry up, or the upstream
    %% process's tick), so it can arrive after the row has moved on: a delayed first hold that
    %% reaches this session after the tick has already asked for a replay would be written AFTER
    %% the replay (COD-05). It is written only if the row still wants exactly this signal: a
    %% hold while the row is `owed' and names this hold id and this session has not written it,
    %% a replay while the row is `asked' and names this ask id. Anything else is counted
    %% (signal_not_sent, reason `stale') and dropped; the replay writes the row's own hold first
    %% (hold_before_replay/2), so the first hold still precedes the first replay in the
    %% messages this process sends its stream relay. That is an order of sends, not of delivery: the relay's backpressure check is made
    %% per command (yuzu_gw_agent_service:relay/4), so it can drop the hold and still send the
    %% replay (COD-R03).
    case signal_wanted(AgentId, Signal, Id, Data) of
        {ok, Row} ->
            Data1 = hold_before_replay(Signal, Row, Data),
            StreamPid ! {send_command, yuzu_gw_guardian_signal:command(Signal, Id)},
            telemetry:execute([yuzu, gw, guardian, signal_sent], #{count => 1},
                              #{signal => Signal, resent => Resent}),
            {keep_state, remember_hold(Signal, Id, Data1)};
        stale ->
            telemetry:execute([yuzu, gw, guardian, signal_not_sent], #{count => 1},
                              #{reason => stale}),
            keep_state_and_data
    end;

streaming(cast, {guardian_signal, Signal, Id, _Resent, _RowSession}, Data) ->
    signal_not_sent(Data, Signal, Id),
    keep_state_and_data;

streaming(cast, {guardian_ack, Refs}, #data{stream_pid = StreamPid})
  when is_pid(StreamPid) ->
    %% No pending entry: the agent sends no reply.
    StreamPid ! {send_command, yuzu_gw_guardian_signal:ack_command(Refs)},
    telemetry:execute([yuzu, gw, guardian, acks_sent], #{count => length(Refs)}, #{}),
    keep_state_and_data;

streaming(cast, {guardian_ack, Refs}, _Data) ->
    acks_dropped(Refs, not_streaming),
    keep_state_and_data;

streaming(info, {stream_data, ResponseFrame}, #data{agent_id = AgentId} = Data) ->
    %% Guardian side-channel ("__guard__") frames are unsolicited (no
    %% command_id in `pending`) and carry a drift event for the control plane,
    %% not a reply to a dispatched command. Intercept and forward them upstream
    %% BEFORE the command-correlation path — otherwise they would hit the
    %% orphan-drop in handle_stream_response/2. AgentId is the gateway-asserted
    %% bound identity (never read from the frame).
    case yuzu_gw_guardian:intercept(AgentId, ResponseFrame,
                                    #{session => Data#data.session_id,
                                      peer => Data#data.peer_addr}) of
        forwarded   -> keep_state_and_data;
        passthrough -> handle_stream_response(ResponseFrame, Data)
    end;

streaming(info, stream_closed, Data) ->
    {next_state, disconnected, Data};

streaming(info, {stream_error, Reason}, Data) ->
    logger:warning("Stream error for agent ~s: ~p",
                   [yuzu_gw_env:log_text(Data#data.agent_id), Reason]),
    {next_state, disconnected, Data};

streaming(info, {'DOWN', MonRef, process, _Pid, _Reason},
          #data{stream_mon = MonRef} = Data) ->
    logger:warning("Stream handler died for agent ~s",
                   [yuzu_gw_env:log_text(Data#data.agent_id)]),
    {next_state, disconnected, Data};

streaming({call, From}, get_info, Data) ->
    {keep_state_and_data, [{reply, From, {ok, format_info(Data, streaming)}}]};

streaming({call, From}, pending_count, #data{pending = Pending}) ->
    {keep_state_and_data, [{reply, From, maps:size(Pending)}]};

streaming(info, {yuzu_gw_registry, unrouted, Id}, Data) ->
    leave_if_own(Id, Data);

streaming(cast, disconnect, Data) ->
    #data{stream_pid = StreamPid} = Data,
    %% Signal the subscribe handler to close the stream.
    case StreamPid of
        undefined -> ok;
        _         -> StreamPid ! close_stream
    end,
    {next_state, disconnected, Data};

streaming(cast, {upstream_reannounced, SessionId},
          #data{session_id = SessionId, agent_id = AgentId, peer_addr = PeerAddr,
               stream_home_id = StreamHomeId}) ->
    %% HA WS-4 4.4 (`#4246` #6, reannounce/2's doc comment): SessionId still
    %% matches this process's own session (the equality is enforced by the
    %% pattern match, not a guard) — re-send the SAME CONNECTED payload this
    %% process already advertised at init/1, republishing gateway_node/
    %% wire_capabilities/stream_home_id through the ordinary session-guarded
    %% path. Does not change `Data` (nothing about THIS process's own state
    %% changed — only the server's independently-installed placement did).
    logger:debug("Agent ~s: upstream adopted replay under session ~s — re-announcing "
                "CONNECTED to converge server-side placement",
                [yuzu_gw_env:log_text(AgentId), yuzu_gw_env:log_text(SessionId)]),
    yuzu_gw_upstream:notify_stream_status(AgentId, SessionId, connected, PeerAddr,
                                          StreamHomeId),
    keep_state_and_data;

streaming(cast, {upstream_reannounced, _OtherSessionId}, Data) ->
    %% This process has since moved on to a DIFFERENT session than the one
    %% the (now-stale) replay drip entry adopted — a benign race between the
    %% drip and a genuine agent reconnect. Ignore; the reconnect's own
    %% CONNECTED already carries the correct, current placement.
    logger:debug("Agent ~s: ignoring stale upstream_reannounced for a superseded session",
                [yuzu_gw_env:log_text(Data#data.agent_id)]),
    keep_state_and_data.

%%--------------------------------------------------------------------
%% State: disconnected — cleanup and terminate
%%--------------------------------------------------------------------

disconnected(enter, _OldState, Data) ->
    do_cleanup(Data),
    {stop, normal, Data};

disconnected(cast, {dispatch, _CommandReq, Waiter}, #data{agent_id = AgentId}) ->
    %% Not reached today (entering this state stops the process), kept so a
    %% dispatch is never dropped here unanswered: an unanswered dispatch held
    %% its fan-out, and the server's forwarding worker, for the router's
    %% timeout. Dispatches still queued when the process stops are answered in
    %% terminate/3 (refuse_queued_dispatches/1).
    refuse_dispatch(agent_disconnected, Waiter, AgentId),
    keep_state_and_data;

disconnected(_EventType, _Event, _Data) ->
    keep_state_and_data.

%%--------------------------------------------------------------------
%% terminate
%%--------------------------------------------------------------------

terminate(Reason, State, #data{agent_id = AgentId} = Data) ->
    %% Dispatches cast to this process that it will never handle (they are
    %% still in the mailbox) are answered first: the router looked this pid up
    %% before it stopped, and nothing else would answer them.
    refuse_queued_dispatches(AgentId),
    terminate_state(Reason, State, Data);
terminate(Reason, State, Data) ->
    %% A restarted owner that stopped before it rebuilt its data (recovering):
    %% the agent id is not known here, and the routing table does not name
    %% this process until recovery has registered it again.
    terminate_state(Reason, State, Data).

terminate_state(normal, _State, Data) ->
    %% Already cleaned up in disconnected(enter, ...), a refused registration
    %% that registered nothing, or a restarted owner that ended the session.
    %% Not restarted: the row goes.
    yuzu_gw_agent_sup:owner_delete(owner_key_of(Data));
terminate_state(Reason, State, Data) when Reason =:= shutdown;
                                          is_tuple(Reason), element(1, Reason) =:= shutdown ->
    %% A supervisor shutdown (planned stop, the agent supervisor escalating)
    %% or a stop asked for: not restarted, so this process ends the session.
    shutdown_cleanup(State, Data),
    yuzu_gw_agent_sup:owner_delete(owner_key_of(Data));
terminate_state(_Reason, registering, _Data) ->
    %% Not registered, not announced: nothing to undo (a restart finds nothing
    %% announced and ends).
    ok;
terminate_state(_Reason, recovering, _Data) ->
    %% The row stays for the next restart.
    ok;
terminate_state(_Reason, _State, #data{owner_key = Key} = Data) when Key =/= undefined ->
    %% Restarted next: the successor sends the DISCONNECTED (one sender, see the
    %% module doc). Only this process knows its pending commands' waiters.
    fail_pending(Data);
terminate_state(_Reason, _State, Data) ->
    %% Not supervised, so never restarted: clean up here.
    do_cleanup(Data),
    ok.

shutdown_cleanup(registering, _Data) ->
    ok;
shutdown_cleanup(disconnected, _Data) ->
    ok;
shutdown_cleanup(recovering, {recover, Key, _Predecessor}) ->
    %% A restarted owner sends its predecessor's DISCONNECTED first thing; a row
    %% still announcing CONNECTED means it was stopped before that.
    case yuzu_gw_agent_sup:owner_row(Key) of
        {ok, #{announced := A, args := Args, home := Home, connected_at := At}}
          when A =:= connected; A =:= ending ->
            announce_disconnected(restored_data(Args, Key, Home, At), normal);
        _ ->
            ok
    end;
shutdown_cleanup(_State, #data{} = Data) ->
    do_cleanup(Data);
shutdown_cleanup(_State, _Data) ->
    ok.

owner_key_of(#data{owner_key = Key})  -> Key;
owner_key_of({recover, Key, _})        -> Key;
owner_key_of(_Data)                    -> undefined.

code_change(_OldVsn, State, Data0, Extra) when is_tuple(Data0), element(1, Data0) =:= data,
                                                tuple_size(Data0) =:= tuple_size(#data{}) - 1 ->
    %% A record from before COD-05: no hold_id_sent (this session has written no hold it knows of;
    %% the next replay writes the row's hold first, which at worst repeats one).
    code_change(_OldVsn, State, erlang:append_element(Data0, undefined), Extra);
code_change(_OldVsn, State, Data0, Extra) when is_tuple(Data0), element(1, Data0) =:= data,
                                                tuple_size(Data0) =:= tuple_size(#data{}) - 2 ->
    %% A record from before OWNER-RESTART: no owner_key (never restarted).
    code_change(_OldVsn, State, erlang:append_element(Data0, undefined), Extra);
code_change(_OldVsn, State, Data0, Extra) when is_tuple(Data0), element(1, Data0) =:= data,
                                                tuple_size(Data0) =:= tuple_size(#data{}),
                                                is_map(element(#data.hostname, Data0)) ->
    %% A record from before the owner kept the hostname alone (2026-10-26):
    %% the field held the whole AgentInfo; only its hostname is kept. Matched
    %% as a tuple, not as #data{}, whose field is now typed binary().
    Info = element(#data.hostname, Data0),
    code_change(_OldVsn, State, setelement(#data.hostname, Data0, hostname_of(Info)), Extra);
code_change(_OldVsn, State, #data{pending = Pending} = Data, _Extra) ->
    %% A pending entry from a version that did not keep the dispatched plugin
    %% is a 3-tuple; it completes with the plugin unknown.
    %% One waiter per entry before waiter lists: a 4-tuple, which becomes a
    %% list of one.
    Pending2 = maps:map(fun(_CmdId, {ReplyTo, FanoutRef, DispatchedAt})
                              when is_pid(ReplyTo) ->
                                {[{ReplyTo, FanoutRef}], DispatchedAt, <<"unknown">>};
                           (_CmdId, {ReplyTo, FanoutRef, DispatchedAt, Plugin})
                              when is_pid(ReplyTo) ->
                                {[{ReplyTo, FanoutRef}], DispatchedAt, Plugin};
                           (_CmdId, Entry) ->
                                Entry
                        end, Pending),
    {ok, State, Data#data{pending = Pending2}};
code_change(_OldVsn, State, Data, _Extra) ->
    %% Anything else (a restarted owner's {recover, Key, Predecessor} before its
    %% first event) is kept as it is: an upgrade must not crash the owner.
    {ok, State, Data}.

%% What OTP prints for this process in a terminate or crash report and in
%% sys:get_status/1: the data without the stored RegisterRequest, which holds
%% the enrollment token, machine certificate and CSR (and is only the replay
%% copy the registry also keeps). Only the reports are affected:
%% sys:get_state/1 still returns the real record.
%%
%% NOT covered here, because OTP prints it from raw data outside this callback
%% (the `reason' stacktrace, whose frames carry the argument list of a failing
%% call and so the whole data record; the mailbox; the init arguments in the
%% supervisor report): yuzu_gw_crash_redact, the logger primary filter
%% yuzu_gw_app installs, rewrites those for the processes of this module. It is
%% NOT in place when this module is used without the application.
%%
%% The queued events (`queue', whose head is the "Last event" of a terminate
%% report) and the postponed ones are reduced to their type: an event can carry
%% a request. No production sender delivers one to this process; this is the
%% belt to that braces.
-spec format_status(map()) -> map().
format_status(Status) ->
    maps:map(fun(data, Data)         -> redact_data(Data);
                (queue, Events)      -> redact_events(Events);
                (postponed, Events)  -> redact_events(Events);
                (_Key, Value)        -> Value
             end, Status).

%% A gen_statem event is {Type, Content}; only the type is kept.
redact_events(Events) when is_list(Events) ->
    [redact_event(E) || E <- Events];
redact_events(_Other) ->
    '$redacted'.

redact_event({Type, _Content}) -> {Type, '$redacted'};
redact_event(_Other)           -> '$redacted'.

%% Shown as a map of the fields (a record with register_req replaced would
%% violate the field's declared type), the way yuzu_gw_upstream shows its state.
redact_data(#data{} = Data) ->
    Fields = maps:from_list(lists:zip(record_info(fields, data), tl(tuple_to_list(Data)))),
    Fields#{register_req := '$redacted'};
redact_data(_Other) ->
    '$redacted'.

%%%===================================================================
%%% Internal functions
%%%===================================================================

%% Correlate a non-Guardian response frame to a pending command and forward it
%% to the waiting caller, or drop it as orphaned. Guardian side-channel frames
%% ("__guard__") are intercepted in streaming/3 before reaching here.
handle_stream_response(ResponseFrame, #data{agent_id = AgentId, pending = Pending} = Data) ->
    CmdId = maps:get(<<"command_id">>, ResponseFrame,
                     maps:get(command_id, ResponseFrame, undefined)),
    Status = maps:get(<<"status">>, ResponseFrame,
                      maps:get(status, ResponseFrame, undefined)),

    case maps:find(CmdId, Pending) of
        {ok, {Waiters0, DispatchedAt, Plugin}} ->
            %% Every live waiter gets the frame; a dead one is dropped.
            Waiters = live_waiters(Waiters0),
            [ReplyTo ! {command_response, FanoutRef, AgentId, ResponseFrame}
             || {ReplyTo, FanoutRef} <- Waiters],

            Running = Pending#{CmdId := {Waiters, DispatchedAt, Plugin}},
            Pending2 = case Status of
                'RUNNING'          -> Running;
                <<"RUNNING">>      -> Running;
                0                  -> Running;  %% proto enum value
                _FinalStatus       ->
                    Duration = erlang:monotonic_time(millisecond) - DispatchedAt,
                    %% The dispatched plugin, the label commands_dispatched_total
                    %% carries, never the response's own (empty) field.
                    telemetry:execute([yuzu, gw, command, completed],
                                      #{duration_ms => Duration},
                                      #{agent_id => AgentId, plugin => Plugin, status => Status}),
                    %% Notify the router that is actually TRACKING this
                    %% fanout. HA WS-4 4.3a fix: that router lives on the
                    %% DISPATCHING node, which — once cross-node routing
                    %% exists (`yuzu_gw_registry:lookup/1`'s `pg` fallback)
                    %% — is not necessarily THIS (the agent process's) node.
                    %% `ReplyTo` is the fanout's `CallerPid` (mgmt-service
                    %% handler process, `yuzu_gw_router.erl`'s `#fanout.from`),
                    %% always co-located with its own node's `yuzu_gw_router`
                    %% (`yuzu_gw_router.erl`'s `?SERVER` is a LOCAL-only
                    %% `gen_server:start_link({local, ...})`) — so
                    %% `node(ReplyTo)` names the right node. The prior local
                    %% `whereis(yuzu_gw_router)` silently no-oped on a
                    %% cross-node dispatch (this agent's OWN node's router,
                    %% which was never tracking a fanout it didn't originate),
                    %% stranding the fanout until the 300s `fanout_timeout`
                    %% fallback — invisible until cross-node routing made this
                    %% reachable. `{Name, Node} ! Msg` is fire-and-forget: an
                    %% unreachable node or unregistered name is silently
                    %% dropped, matching the previous local `undefined -> ok`
                    %% no-op semantics exactly.
                    %% One terminal per waiter, each for its own fan-out.
                    [{yuzu_gw_router, node(ReplyTo)} ! {fanout_terminal, FanoutRef, AgentId}
                     || {ReplyTo, FanoutRef} <- Waiters],
                    maps:remove(CmdId, Pending)
            end,
            {keep_state, Data#data{pending = Pending2}};

        error ->
            case yuzu_gw_guardian_signal:is_signal_reply(CmdId) of
                true ->
                    %% The agent's answer to a hold or replay of the gateway's own: `held',
                    %% `done', `busy' or a failure that says it keeps no copy, applied to the
                    %% row by guardian_reply/2 (anything else is counted and dropped: a reply
                    %% to a signal the row has since replaced, a success with another word,
                    %% any other failure). Never forwarded upstream and never a pending entry.
                    {keep_state, guardian_reply(yuzu_gw_guardian_signal:reply(ResponseFrame), Data)};
                false ->
                    logger:debug("Orphaned response from ~s for cmd ~s",
                                 [yuzu_gw_env:log_text(AgentId), yuzu_gw_env:log_text(CmdId)]),
                    keep_state_and_data
            end
    end.

%% What the agent's answer to a signal does (#10803). Every change is a swap
%% of the whole row read, against the id the row names, so an answer to an older signal, a
%% round that is over or a row that has gone changes nothing and is counted as dropped.
guardian_reply(Reply, Data) ->
    case guardian_reply_(Reply, Data) of
        {hold_sent, HoldId} -> Data#data{hold_id_sent = HoldId};
        _Nothing            -> Data
    end.

guardian_reply_({held, HoldId}, #data{agent_id = AgentId}) ->
    case yuzu_gw_guardian_store:ack_hold(AgentId, HoldId) of
        {ok, _}   -> telemetry:execute([yuzu, gw, guardian, hold_acked], #{count => 1}, #{});
        _NotCurrent -> reply_dropped(AgentId)
    end;
guardian_reply_({done, AskId}, #data{agent_id = AgentId, stream_pid = StreamPid}) ->
    HoldId = yuzu_gw_guardian_signal:new_id(),
    Now = erlang:monotonic_time(millisecond),
    case yuzu_gw_guardian_store:done(AgentId, AskId, Now, HoldId) of
        {ok, #{state := settled}} ->
            telemetry:execute([yuzu, gw, guardian, replay_answered], #{count => 1},
                              #{answer => done});
        {ok, #{state := owed}} ->
            %% A report was given up again while the round was out: the agent's copy may
            %% hold it, so the row is owed again, held at once.
            telemetry:execute([yuzu, gw, guardian, replay_answered], #{count => 1},
                              #{answer => unclean}),
            send_hold(StreamPid, HoldId, true);
        _NotThisRound ->
            reply_dropped(AgentId)
    end;
guardian_reply_({busy, AskId}, #data{agent_id = AgentId}) ->
    NotBefore = erlang:monotonic_time(millisecond) + ?BUSY_RETRY_MS,
    case yuzu_gw_guardian_store:release_ask(AgentId, AskId, NotBefore) of
        {ok, _} -> telemetry:execute([yuzu, gw, guardian, replay_answered], #{count => 1},
                                     #{answer => busy});
        _NotThisRound -> reply_dropped(AgentId)
    end;
guardian_reply_({no_copy, Id}, #data{agent_id = AgentId, session_id = SessionId}) ->
    %% The agent does not know the signal or has no engine (the two texts of
    %% yuzu_gw_guardian_signal:reply/1): it keeps no copy of its reports for the gateway to ask
    %% for. Its row stops all asking and holding, for this session, but only if the answer names
    %% the row's CURRENT hold or ask id and the row is this session's (one swap, in the store):
    %% an answer to an older signal, or from a superseded session that still streams, is not
    %% proof about the row now.
    case yuzu_gw_guardian_store:no_custody(AgentId, Id, SessionId) of
        {ok, _} ->
            telemetry:execute([yuzu, gw, guardian, no_custody], #{count => 1}, #{}),
            yuzu_gw_safe_call:warn_limited(guardian_no_custody,
                "Agent ~s answered a guardian signal with a failure: it keeps no copy of its "
                "guardian reports for the gateway to ask for; not asking again this session",
                [yuzu_gw_env:log_text(AgentId)]);
        _NotCurrentOrAlready ->
            reply_dropped(AgentId)
    end;
guardian_reply_({failure, _Id}, #data{agent_id = AgentId}) ->
    %% Any other failure (a passing fault of the agent, "guardian dispatch threw (firewalled)"):
    %% it proves nothing about a copy, so the row is left as it is; counted and logged.
    yuzu_gw_safe_call:warn_limited(guardian_signal_failure,
        "Agent ~s answered a guardian signal with a failure that does not say it keeps no copy; "
        "its row is unchanged", [yuzu_gw_env:log_text(AgentId)]),
    reply_dropped(AgentId);
guardian_reply_(other, #data{agent_id = AgentId}) ->
    reply_dropped(AgentId).

%% Write a hold the session was asked to send now (the answer `done' to a round that did not
%% cover everything). Returns {hold_sent, HoldId} when it was written (the caller remembers it).
send_hold(StreamPid, HoldId, Resent) when is_pid(StreamPid) ->
    StreamPid ! {send_command, yuzu_gw_guardian_signal:command(hold, HoldId)},
    telemetry:execute([yuzu, gw, guardian, signal_sent], #{count => 1},
                      #{signal => hold, resent => Resent}),
    {hold_sent, HoldId};
send_hold(_StreamPid, _HoldId, _Resent) ->
    ok.

%% An answer to a signal that changed nothing: counted, and logged at debug.
reply_dropped(AgentId) ->
    telemetry:execute([yuzu, gw, guardian, signal_reply_dropped], #{count => 1}, #{}),
    logger:debug("Agent ~s answered a guardian signal; dropped", [yuzu_gw_env:log_text(AgentId)]).

%% The row a signal is still wanted for (COD-05): `{ok, Row}' when the row is `owed' and names
%% this hold (a hold this session has not already written), or `asked' and names this ask (a
%% replay); `stale' for anything else, including no row.
signal_wanted(AgentId, hold, Id, #data{hold_id_sent = Sent}) ->
    case yuzu_gw_guardian_store:owed(AgentId) of
        #{state := owed, hold_id := Id} = Row when Id =/= Sent -> {ok, Row};
        _Else -> stale
    end;
signal_wanted(AgentId, replay, Id, _Data) ->
    case yuzu_gw_guardian_store:owed(AgentId) of
        #{state := asked, ask_id := Id} = Row -> {ok, Row};
        _Else -> stale
    end.

%% A replay goes after the hold of its row: if the row's hold has not been acknowledged and
%% this session has not written it (its own cast is still on the way, or was dropped), it is
%% written now, so the agent holds before it replays.
hold_before_replay(replay, #{hold_id := HoldId, hold_acked := false},
                   #data{stream_pid = StreamPid, hold_id_sent = Sent} = Data)
  when is_binary(HoldId), HoldId =/= Sent ->
    _ = send_hold(StreamPid, HoldId, false),
    Data#data{hold_id_sent = HoldId};
hold_before_replay(_Signal, _Row, Data) ->
    Data.

remember_hold(hold, Id, Data) -> Data#data{hold_id_sent = Id};
remember_hold(replay, _Id, Data) -> Data.

%% A signal the session could not write because it is not streaming (#10803): a replay
%% was asked, so its row goes back to `owed' and is not asked again for 5 s (a hold needs
%% nothing: the tick renews it).
signal_not_sent(#data{agent_id = AgentId}, replay, Id) ->
    _ = yuzu_gw_guardian_store:release_ask(AgentId, Id,
                                           erlang:monotonic_time(millisecond) + ?NOT_STREAMING_RETRY_MS),
    signal_not_sent();
signal_not_sent(_Data, _Signal, _Id) ->
    signal_not_sent().

signal_not_sent() ->
    telemetry:execute([yuzu, gw, guardian, signal_not_sent], #{count => 1},
                      #{reason => not_streaming}).

%% The registry no longer routes AgentId to this process (a newer registration
%% replaced it): leave `{agent, AgentId}' so the cross-node lookup fallback
%% cannot pick this process. The process keeps running until its stream ends.
leave_if_own(AgentId, #data{agent_id = AgentId}) ->
    _ = yuzu_gw_registry:leave_agent_group(AgentId),
    keep_state_and_data;
leave_if_own(_OtherId, _Data) ->
    keep_state_and_data.

do_cleanup(#data{agent_id = AgentId, session_id = SessionId, owner_key = Key} = Data) ->
    %% The session is ending on purpose: a successor (if this process is killed
    %% from here on) re-sends the DISCONNECTED but does not recover it.
    ok = yuzu_gw_agent_sup:owner_set(Key, [{announced, ending}]),
    %% Leave the cross-node lookup group first (pg would also drop this
    %% process when it exits), then deregister from the routing table. Fenced
    %% on this process and its own session: if the agent already reconnected
    %% under a newer session, only this session's index entry goes.
    _ = yuzu_gw_registry:leave_agent_group(AgentId),
    yuzu_gw_registry:deregister_agent(AgentId, self(), SessionId),
    clear_owed_row(AgentId, SessionId),
    fail_pending(Data),
    announce_disconnected(Data, normal).

%% Send a dispatched command to the agent's stream and record its waiter.
dispatch_to_stream(CommandReq, {ReplyTo, FanoutRef}, Data) ->
    #data{stream_pid = StreamPid, agent_id = AgentId, pending = Pending} = Data,
    CmdId = command_id_of(CommandReq),
    Plugin = maps:get(<<"plugin">>, CommandReq,
                      maps:get(plugin, CommandReq, <<"unknown">>)),

    %% Send command to the subscribe handler, which writes it to the HTTP/2 stream.
    %% CommandReq is forwarded whole — `dispatch_tag` (field 9) rides through
    %% untouched here exactly like `payload` (field 8) does: neither is read
    %% or rebuilt on this path, so the stream handler's gpb re-encode is the
    %% only place either field could be lost, and both are mirrored into the
    %% gateway's vendored agent.proto for that reason.
    StreamPid ! {send_command, CommandReq},

    telemetry:execute([yuzu, gw, command, dispatched],
                      #{count => 1},
                      #{agent_id => AgentId, plugin => Plugin,
                        command_id => CmdId}),

    Pending2 = Pending#{CmdId => {[{ReplyTo, FanoutRef}],
                                  erlang:monotonic_time(millisecond), Plugin}},
    {keep_state, Data#data{pending = Pending2}}.

%% The command id of a CommandRequest (decoded maps use atom keys, the
%% binary key is accepted as the rest of this module does).
command_id_of(CommandReq) ->
    maps:get(<<"command_id">>, CommandReq, maps:get(command_id, CommandReq, undefined)).

%% Answer a dispatch this process will not send to the agent: the waiter (the
%% management handler of the fan-out) gets a command_error, which it streams
%% as this agent's FAILURE, and the router TRACKING the fan-out (on the
%% waiter's node, see handle_stream_response/2) counts it as this agent's
%% terminal. Both, always: the error alone leaves the fan-out open until the
%% router's timeout.
refuse_dispatch(Why, {ReplyTo, FanoutRef}, AgentId) ->
    ReplyTo ! {command_error, FanoutRef, AgentId, Why},
    {yuzu_gw_router, node(ReplyTo)} ! {fanout_terminal, FanoutRef, AgentId},
    ok.

%% Answer, as agent_disconnected, every dispatch still in this process's
%% mailbox (called from terminate/3). gen_statem:cast/2 delivers
%% `{'$gen_cast', Msg}', the format matched here. Only dispatch casts are
%% taken; any other message is left where it is.
refuse_queued_dispatches(AgentId) ->
    receive
        {'$gen_cast', {dispatch, _CommandReq, {ReplyTo, FanoutRef} = Waiter}}
          when is_pid(ReplyTo), is_reference(FanoutRef) ->
            refuse_dispatch(agent_disconnected, Waiter, AgentId),
            refuse_queued_dispatches(AgentId)
    after 0 ->
        ok
    end.

%% The session ended for good: the gateway no longer owes this agent a replay on this
%% session, and a reconnect is when an agent build that keeps its own copy resends it, so the
%% owed row goes, which is what lets the owed gauges fall. Fenced like the deregistration above:
%% a session that a newer one of the same agent superseded ends later than the newer
%% one starts, and its row (the agent's, marked for the live session) is not its to
%% delete. Called after the deregistration, so a session of this agent that the registry
%% still routes is another process's.
clear_owed_row(AgentId, SessionId) ->
    Self = self(),
    case yuzu_gw_registry:lookup_local_session(AgentId) of
        {ok, {Other, _}} when Other =/= Self -> ok;
        _                                    -> drop_row_of_session(AgentId, SessionId)
    end.

%% Delete the agent's row only if it is THIS session's: only the end of the session that owns a row
%% may drop it (UP3-4). A row that names no session (an owner restart or a silent registry made it,
%% yuzu_gw_guardian_store:adopt_row/3) is any session's, so an unrelated session's end, which can
%% come late and with no other session registered, must not delete the debt a live session was
%% just given: it waits for the session that comes back or for the absence reaper (120 s, counted
%% `absent'). A session with no id owns nothing. A row it deletes that is owed a replay is counted
%% (`session_ended'); a `settled' or `no_custody' row owes nothing and goes uncounted. The row is
%% read once and deleted only if it is still that row (#10803).
drop_row_of_session(AgentId, SessionId) when SessionId =/= undefined ->
    case yuzu_gw_guardian_store:owed(AgentId) of
        #{session := SessionId, state := State} = Row ->
            case yuzu_gw_guardian_store:delete_owed(Row) of
                true when State =:= owed; State =:= asked -> owed_dropped(session_ended);
                _                                         -> ok
            end;
        _OtherSessionsNoSessionOrNone ->
            ok
    end;
drop_row_of_session(_AgentId, undefined) ->
    ok.

%% The agent's row names a session other than SessionId (both known): it is not this
%% session's. Deleted as read (a newer mark makes a new row that this does not take).
drop_row_of_other_session(AgentId, SessionId) ->
    case yuzu_gw_guardian_store:owed(AgentId) of
        #{session := RowSession} = Row
          when RowSession =/= undefined, SessionId =/= undefined, RowSession =/= SessionId ->
            drop_stale_row(AgentId, Row);
        _ ->
            ok
    end.

%% Delete Row, a row of another session than this one's, only while THIS session is the one the
%% registry names: a session that a newer one superseded before it reached streaming (or before
%% its signal was handled) still runs, and the row it finds may be the live session's debt;
%% deleting it would owe the agent nothing and the live session never be told (design doc
%% section 24: never delete on inference). The row was read BEFORE the registry is asked, so a
%% row the live session wrote was written after that session registered, and the registry then
%% names it, not this one: the answer below is `false' and the row stays. A registry that cannot
%% say (no table, a session of another process) leaves the row too. The delete itself is of the
%% exact row read, as everywhere (delete_owed/1).
drop_stale_row(AgentId, Row) ->
    case this_session_is_live(AgentId) of
        true ->
            case yuzu_gw_guardian_store:delete_owed(Row) of
                true  -> owed_dropped(stale_session);
                false -> ok
            end;
        false ->
            ok
    end.

%% The registry names this process, as a positive answer: not "nobody else is named".
this_session_is_live(AgentId) ->
    Self = self(),
    case yuzu_gw_registry:lookup_local_session(AgentId) of
        {ok, {Self, _SessionId}} -> true;
        _                        -> false
    end.

owed_dropped(Reason) ->
    telemetry:execute([yuzu, gw, guardian, owed_dropped], #{count => 1}, #{reason => Reason}).

%% Delete the row as it stands now (read once, then deleted only if it is still that row: a
%% mark in between made a new episode, which this session's end does not own), and only while
%% the registry names this session (see drop_stale_row/2: a newer session that registered
%% after this one's answer and marked its own row owns what it finds).
drop_owed_row(AgentId) ->
    case yuzu_gw_guardian_store:owed(AgentId) of
        none ->
            ok;
        Row ->
            _ = this_session_is_live(AgentId) andalso yuzu_gw_guardian_store:delete_owed(Row),
            ok
    end.

%% Notify pending command waiters that the agent disconnected, and notify the
%% router so it can complete fanout tracking.
fail_pending(#data{agent_id = AgentId, pending = Pending}) ->
    %% Every waiter of every pending command, each answered once.
    maps:foreach(fun(_CmdId, {Waiters, _DispatchedAt, _Plugin}) ->
        [begin
             ReplyTo ! {command_error, FanoutRef, AgentId, agent_disconnected},
             %% HA WS-4 4.3a fix: route to the DISPATCHING node's router, same
             %% reasoning as handle_stream_response/2 above.
             {yuzu_gw_router, node(ReplyTo)} ! {fanout_terminal, FanoutRef, AgentId}
         end || {ReplyTo, FanoutRef} <- Waiters]
    end, Pending).

%% The waiters still worth answering: a waiter on this node whose process has
%% ended is dropped (it frees its place under ?MAX_WAITERS_PER_COMMAND). A
%% waiter on another node is kept: is_process_alive/1 answers only for local
%% processes, and a message to a dead remote pid is dropped harmlessly.
live_waiters(Waiters) ->
    [W || {ReplyTo, _} = W <- Waiters,
          node(ReplyTo) =/= node() orelse is_process_alive(ReplyTo)].

%% Tell telemetry, the server and watchers that the session ended. Reason:
%% normal (this owner ended it) or owner_crashed (a restarted owner ends its
%% predecessor's session).
announce_disconnected(#data{agent_id = AgentId, session_id = SessionId,
                            connected_at = ConnectedAt, peer_addr = PeerAddr,
                            stream_home_id = StreamHomeId}, Reason) ->
    Duration = case ConnectedAt of
        undefined -> 0;
        T         -> max(0, erlang:system_time(millisecond) - T)
    end,

    telemetry:execute([yuzu, gw, agent, disconnected],
                      #{count => 1, duration_ms => Duration},
                      #{agent_id => AgentId, reason => Reason}),

    %% Notify C++ server. The session's own StreamHomeId, the one its CONNECTED
    %% carried (minted by the session's first owner) — never a freshly-minted
    %% value — so the server can match this
    %% DISCONNECTED to the placement it actually tears down (HA WS-4).
    yuzu_gw_upstream:notify_stream_status(AgentId,
                                           SessionId,
                                           disconnected,
                                           PeerAddr,
                                           StreamHomeId),

    %% Notify WatchEvents subscribers.
    notify_watchers(#{agent_id    => AgentId,
                      occurred_at => #{millis_epoch => erlang:system_time(millisecond)},
                      event       => {disconnected, #{reason => atom_to_binary(Reason)}}}),

    logger:info("Agent ~s disconnected (was connected ~bms)",
                [yuzu_gw_env:log_text(AgentId), Duration]),
    ok.

notify_watchers(Event) ->
    Watchers = pg:get_members(yuzu_gw, event_watchers),
    lists:foreach(fun(W) -> W ! {agent_event, Event} end, Watchers).

ensure_binary(undefined) -> <<>>;
ensure_binary(B) when is_binary(B) -> B.

%% The hostname from an AgentInfo map (atom keys from gpb, binary keys from a
%% hand-built map in tests). gpb always yields a binary (a missing hostname
%% decodes to <<>>); a non-binary value from a hand-built map becomes <<>> so
%% the record's `hostname :: binary()' type holds.
-spec hostname_of(map()) -> binary().
hostname_of(AgentInfo) ->
    case maps:get(<<"hostname">>, AgentInfo, maps:get(hostname, AgentInfo, <<>>)) of
        H when is_binary(H) -> H;
        _ -> <<>>
    end.

extract_plugin_names(AgentInfo) ->
    Plugins = maps:get(<<"plugins">>, AgentInfo,
                       maps:get(plugins, AgentInfo, [])),
    [maps:get(<<"name">>, P, maps:get(name, P, <<"unknown">>)) || P <- Plugins].

%% The answer to get_info/1 (GetAgent reads plugins, hostname and
%% connected_at). It no longer carries the agent's whole AgentInfo: the process
%% does not keep it (see #data.hostname).
format_info(#data{agent_id = AgentId, session_id = SessionId,
                   plugins = Plugins, connected_at = ConnectedAt,
                   hostname = Hostname, peer_addr = PeerAddr,
                   pending = Pending}, State) ->
    #{agent_id     => AgentId,
      session_id   => SessionId,
      state        => State,
      plugins      => Plugins,
      hostname     => Hostname,
      connected_at => ConnectedAt,
      peer_addr    => PeerAddr,
      pending_cmds => maps:size(Pending)}.
