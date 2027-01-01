%%%-------------------------------------------------------------------
%%% @doc Agent-facing gRPC service — implements AgentService.
%%%
%%% Agents connect here using the exact same proto they already use.
%%% Zero agent-side changes required.
%%%
%%% - Register: proxied upstream to C++ server
%%% - Subscribe: terminated locally, one yuzu_gw_agent process spawned
%%% - Heartbeat: admitted per session and connection, then buffered for
%%%   batch upstream delivery
%%% - ReportInventory: admitted per session and connection (as Heartbeat),
%%%   then proxied upstream
%%% - ExecuteCommand: not used (Subscribe is the primary channel)
%%%
%%% Calling conventions (yuzu_grpc_runner):
%%%   Unary:         Module:Fun(Ctx, Request) -> {ok, Response, Ctx} | {grpc_error, {Status, Msg}}
%%%   Server stream: Module:Fun(Request, Stream) -> ok | {grpc_error, {Status, Msg}}
%%%   Bidi:          Module:Fun(Ref, Stream)  -> ok | {grpc_error, {Status, Msg}}
%%%                  (loops until the stream ends)
%%% A handler may also throw({grpc_error, {Status, Msg}}) from anywhere.
%%% An error may carry extra trailer fields as a third element, returned or
%%% thrown: {grpc_error, {Status, Msg}, #{Name => Value}} (binaries; checked by
%%% yuzu_grpc_frame:normalize_extra_trailers/1, see yuzu_grpc_runner). Register
%%% uses it for the retry delay of a load-shedding refusal.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_agent_service).

-include("yuzu_grpc.hrl").

%% service callbacks (yuzu_grpc_runner)
-export([register/2,
         subscribe/2,
         heartbeat/2,
         execute_command/2,
         report_inventory/2]).

%% The reservation guard's process body (proc_lib entry point, see guard/1).
-export([reservation_guard/2]).

%% The Subscribe relay loop, run by subscribe/2 once the owner is started.
%% Exported for tests (yuzu_gw_owner_restart_tests runs it as a stand-in
%% stream).
-export([stream_loop/3]).

%% The bound on a Register's agent id, the same condition the server applies in
%% GatewayUpstreamServiceImpl::ProxyRegister (and in the direct Register) before
%% anything else: `info.agent_id().empty() || info.agent_id().size() >
%% auth::kMaxAgentIdLength' (server/core/src/gateway_service_impl.cpp, the check
%% under the "agent_id length bound" comment; kMaxAgentIdLength = 256 in
%% server/core/include/yuzu/server/auth_types.hpp). Bytes, not characters. The gateway
%% forwards the agent's RegisterRequest as it is, so without the same bound here
%% a request the server refuses as wrong would be forwarded, and a request fault
%% must not count against the circuit breaker. A change to the server's constant
%% must change this one.
-define(MAX_AGENT_ID_BYTES, 256).
%% The proxied-call refusals answered UNAVAILABLE (see retryable_error/2).
%% upstream_unavailable: the upstream client or its permit regulator is not
%% running (restarting under its supervisor); no RPC was made.
-define(RETRYABLE(Reason), (Reason =:= circuit_open orelse Reason =:= overloaded orelse
                            Reason =:= deadline orelse Reason =:= stopping orelse
                            Reason =:= upstream_unavailable)).

%%--------------------------------------------------------------------
%% Register — proxy to C++ server
%%--------------------------------------------------------------------

register(Ctx, RegisterReq) ->
    case check_agent_id(RegisterReq) of
        ok ->
            register_checked(Ctx, RegisterReq);
        {refused, Size} ->
            %% Answered here, before a reservation and before any upstream call:
            %% the server would answer the same status, and the gateway used to
            %% count that answer as a failure of the upstream (see
            %% ?MAX_AGENT_ID_BYTES). The line carries the size, never the id.
            telemetry:execute([yuzu, gw, register, refused],
                              #{count => 1}, #{reason => <<"agent_id_length">>}),
            yuzu_gw_safe_call:warn_limited(
              register_refused,
              "Register refused: the agent id is empty or longer than ~b bytes (size ~b bytes)",
              [?MAX_AGENT_ID_BYTES, Size]),
            {grpc_error, {?GRPC_STATUS_INVALID_ARGUMENT,
                          <<"agent_id length exceeds 256 bytes or is empty">>}}
    end.

register_checked(Ctx, RegisterReq0) ->
    %% The address of the agent, as the gateway decided it (yuzu_grpc_origin):
    %% the TCP peer, or the address a TRUSTED proxy vouched for. It is put in
    %% RegisterRequest.gateway_observed_peer, which is gateway-authoritative: the
    %% field is set here whatever the agent put in it, to an empty value when the
    %% gateway has no observation (a trusted proxy gave no usable address). The
    %% server records it as the agent's source_ip and trusts it on this path, so
    %% passing the agent's own value through would let an agent choose the
    %% address its registration is attributed to.
    Origin = origin_text(Ctx),
    %% WP01: the client certificate the agent presented in the TLS handshake, as the
    %% gateway witnessed it (PEM, empty when none), and whether THIS LISTENER can
    %% witness at all (yuzu_grpc:witnessing/1: TLS with witness_client_cert). Both are gateway-authoritative on the same terms
    %% as gateway_observed_peer: set here UNCONDITIONALLY, so whatever the agent put
    %% in them is discarded (an agent must not be able to name a certificate or
    %% claim an attestation), and the marker is what lets the server tell "a
    %% witnessing listener saw no certificate" from "a listener that never asked"
    %% (plaintext, or TLS without witness_client_cert). The
    %% value is evidence, not a verdict: the server checks it against its own CA.
    RegisterReq = RegisterReq0#{gateway_observed_peer => Origin,
                                gateway_attested_peer_cert_pem => peer_cert_pem(Ctx),
                                gateway_attests_peer_cert => yuzu_grpc:witnessing(Ctx)},
    PeerAddr = case Origin of
        <<>> -> <<"unknown">>;
        _ -> Origin
    end,

    %% A slot on the connection is RESERVED before the registration goes
    %% upstream: the check and the claim are one step in the registry, so
    %% concurrent Registers on one connection admit at most the quota and a
    %% refused one leaves nothing on the server. The reservation becomes the
    %% pending row in store_pending/3 and is released here on every other way out.
    %% This process can be killed while it waits for the upstream (the stream was
    %% reset, its deadline passed, the connection closed), and a kill skips the
    %% `after' clause: a guard process watching this one releases the reservation
    %% then, promptly (see guard/1).
    AgentInfo0 = maps:get(info, RegisterReq, maps:get(<<"info">>, RegisterReq, #{})),
    AgentId0 = extract_agent_id(AgentInfo0),
    %% Load shedding, before anything is reserved or sent to the server: while
    %% the owner starts already asked for are not done (the agent supervisor or
    %% the registry is behind), a registration would be finished too late to be
    %% of use and would add to what the gateway is behind with
    %% (yuzu_gw_owner_admission).
    case yuzu_gw_owner_admission:register_admission() of
        ok ->
            register_admitted(Ctx, RegisterReq, PeerAddr, AgentId0);
        {busy, Why} ->
            telemetry:execute([yuzu, gw, register, refused], #{count => 1}, #{reason => Why}),
            shed(Why)
    end.

%% The answer to a Register the gateway sheds. It carries how long the agent
%% should stay away as a trailer field (yuzu_gw_retry_hint): an agent that
%% reads the field waits at least that long, and one that does not know it
%% (a build older than issue #10067) retries with its own growing delay.
shed(owner_start_backlog = Why) ->
    Hint = yuzu_gw_retry_hint:trailers(yuzu_gw_owner_admission:retry_delay_ms()),
    case map_size(Hint) of
        0 -> {grpc_error, {?GRPC_STATUS_UNAVAILABLE, busy_message(Why)}};
        _ -> {grpc_error, {?GRPC_STATUS_UNAVAILABLE, busy_message(Why)}, Hint}
    end.

busy_message(owner_start_backlog) ->
    <<"Registration not accepted: the gateway is busy starting agent sessions; "
      "retry later">>.

register_admitted(Ctx, RegisterReq, PeerAddr, AgentId0) ->
    case yuzu_gw_registry:reserve_session(yuzu_gw_conn:key_from_ctx(Ctx), AgentId0) of
        {ok, Reservation} ->
            Guard = guard(Reservation),
            try
                register_upstream(Ctx, RegisterReq, PeerAddr, Reservation)
            after
                yuzu_gw_registry:release_session(Reservation),
                disarm(Guard)
            end;
        {error, session_limit} ->
            session_limit_error();
        {error, registry_unavailable} ->
            %% Nothing was proxied: the session could not be matched by Subscribe.
            logger:warning("Register failed: registry_unavailable"),
            {grpc_error, {?GRPC_STATUS_INTERNAL,
                          <<"Registration failed: registry unavailable">>}}
    end.

%% A process that releases Reservation when the calling process dies before it
%% disarms the guard. Releasing is idempotent and keyed by the reservation's own
%% reference, so a guard that fires after the reservation became a pending row
%% (the reservation is gone by then) removes nothing. The guard is not linked:
%% it must outlive the process it watches.
guard(undefined) ->
    undefined;
guard(Reservation) ->
    proc_lib:spawn(?MODULE, reservation_guard, [self(), Reservation]).

disarm(undefined) ->
    ok;
disarm(Guard) ->
    Guard ! {disarm, self()},
    ok.

%% @private
reservation_guard(Watched, Reservation) ->
    Mon = erlang:monitor(process, Watched),
    receive
        {disarm, Watched} ->
            erlang:demonitor(Mon, [flush]),
            ok;
        {'DOWN', Mon, process, Watched, _Reason} ->
            yuzu_gw_registry:release_session(Reservation)
    end.

%% The DER certificate the agent presented on this connection as PEM text, or <<>>.
peer_cert_pem(Ctx) ->
    case yuzu_grpc:peer_cert(Ctx) of
        Der when is_binary(Der), byte_size(Der) > 0 ->
            public_key:pem_encode([{'Certificate', Der, not_encrypted}]);
        _ ->
            <<>>
    end.

%% The origin address of a call as text (a bare IP), or <<>> when it has none.
origin_text(Ctx) ->
    case yuzu_grpc:origin(Ctx) of
        {Ip, _How} -> yuzu_grpc_origin:format(Ip);
        undefined -> <<>>
    end.

register_upstream(Ctx, RegisterReq, PeerAddr, Reservation) ->
    case yuzu_gw_upstream:proxy_register(RegisterReq, upstream_opts(Ctx)) of
        {ok, #{accepted := false} = Response} ->
            %% The server refused this Register (denied, pending approval,
            %% invalid token) with gRPC OK and accepted=false, and minted no
            %% session. Nothing is stored: a pending row here would let an empty
            %% or guessed x-yuzu-session-id complete a registration the server
            %% rejected (F29). The agent still gets the server's answer verbatim.
            yuzu_gw_safe_call:warn_limited(
              register_rejected, "Register not accepted by the server; nothing stored", []),
            {ok, Response, Ctx};
        {ok, #{accepted := true, session_id := <<>>,
               issued_certificate := Cert} = Response}
          when is_binary(Cert), Cert =/= <<>> ->
            %% An enrolment request came again, usually from an agent that never
            %% received the answer: the server sends the recorded certificate
            %% again and opens no session. Nothing is stored; an agent that holds
            %% the private key registers again with the certificate.
            {ok, Response, Ctx};
        {ok, #{session_id := Sid}} when not is_binary(Sid); Sid =:= <<>> ->
            %% accepted but no server-minted session id: unusable as a key.
            yuzu_gw_safe_call:warn_limited(
              register_failed, "Upstream Register failed: answer carries no session id", []),
            {grpc_error, {?GRPC_STATUS_INTERNAL,
                          <<"Upstream registration failed: malformed response">>}};
        {ok, Response} when is_map(Response) ->
            %% Stash the session_id and agent_info; the agent process is
            %% created when Subscribe arrives (matched by session_id).
            SessionId = maps:get(session_id, Response,
                                 maps:get(<<"session_id">>, Response, undefined)),
            AgentInfo = maps:get(info, RegisterReq,
                                 maps:get(<<"info">>, RegisterReq, #{})),
            AgentId = extract_agent_id(AgentInfo),

            %% Store pending registration for Subscribe matching.
            %% register_req is the verbatim RegisterRequest; it is carried
            %% through to the agent process so the registry can stash it
            %% for upstream-reconnect replay. conn_key is the connection
            %% this Register arrived on: until Subscribe is admitted, a
            %% heartbeat for the pending session is admitted only on it.
            case yuzu_gw_registry:store_pending(SessionId,
                                #{agent_id  => AgentId,
                                  agent_info => AgentInfo,
                                  register_req => RegisterReq,
                                  peer_addr  => PeerAddr,
                                  conn_key   => yuzu_gw_conn:key_from_ctx(Ctx),
                                  registered_at => erlang:system_time(millisecond)},
                                Reservation) of
                ok ->
                    logger:info("Agent ~s registered, awaiting Subscribe",
                                [yuzu_gw_env:log_text(AgentId)]),
                    {ok, Response, Ctx};
                {error, superseded} ->
                    %% A newer Register of this agent id on the connection
                    %% committed first: this session will never be matched by
                    %% Subscribe, and the registry is healthy. The agent retries
                    %% on any non-OK status; UNAVAILABLE is the retryable class
                    %% (the session cap answers it too), not a server fault.
                    logger:info("Register superseded by a newer registration"),
                    {grpc_error, {?GRPC_STATUS_UNAVAILABLE,
                                  <<"Registration superseded by a newer registration">>}};
                {error, registry_unavailable} ->
                    %% The registry is not running: the session cannot be
                    %% matched by Subscribe, so the agent must register again.
                    logger:warning("Register failed: registry_unavailable"),
                    {grpc_error, {?GRPC_STATUS_INTERNAL,
                                  <<"Registration failed: registry unavailable">>}};
                {error, session_limit} ->
                    session_limit_error();
                {error, invalid_session} ->
                    yuzu_gw_safe_call:warn_limited(
                      register_invalid_session,
                      "Register failed: the registry refused the session id as a pending key", []),
                    {grpc_error, {?GRPC_STATUS_INTERNAL,
                                  <<"Upstream registration failed: malformed response">>}}
            end;

        {ok, _NotAMap} ->
            %% An OK whose message is not a decoded response: the same failure
            %% as an RPC error, with no body in the log or in the error.
            yuzu_gw_safe_call:warn_limited(
              register_failed, "Upstream Register failed: answer is not a response message", []),
            {grpc_error, {?GRPC_STATUS_INTERNAL,
                          <<"Upstream registration failed: malformed response">>}};

        {error, {overloaded, AfterMs}} ->
            %% The queue is too long for this Register: the regulator gave it a
            %% time to come back (yuzu_gw_upstream_regulator).
            hinted(retryable_error(<<"Registration">>, overloaded),
                   yuzu_gw_retry_hint:turn_trailers(AfterMs));

        {error, stopping} ->
            %% No time to stay away: another gateway can take the agent now.
            retryable_error(<<"Registration">>, stopping);

        {error, Reason} when ?RETRYABLE(Reason) ->
            %% No turn to give: spread the return, so that the agents refused
            %% together do not come back together.
            hinted(retryable_error(<<"Registration">>, Reason),
                   yuzu_gw_retry_hint:spread_trailers());

        {error, Reason} ->
            yuzu_gw_safe_call:warn_limited(register_failed,
                                           "Upstream Register failed: ~p", [Reason]),
            {grpc_error, {?GRPC_STATUS_INTERNAL,
                          iolist_to_binary(
                              io_lib:format("Upstream registration failed: ~p", [Reason]))}}
    end.

%%--------------------------------------------------------------------
%% Subscribe — terminate bidi stream locally
%%
%% Called as subscribe(Ref, Stream) in its own process, where:
%%   Ref    = make_ref() used as the mailbox key for incoming agent data
%%   Stream = the stream handle (opaque; use the yuzu_grpc_stream API)
%%
%% Incoming data (agent -> gateway) arrives as {Ref, DecodedMap} messages.
%% To send data (gateway -> agent) use yuzu_grpc_stream:send(Stream, Msg).
%% Stream end is signalled as {Ref, eos}.
%%--------------------------------------------------------------------

subscribe(Ref, State) ->
    Ctx = yuzu_grpc_stream:ctx(State),
    Headers = yuzu_grpc:headers(Ctx),
    SessionId = maps:get(<<"x-yuzu-session-id">>, Headers, undefined),

    case SessionId of
        Missing when Missing =:= undefined; Missing =:= <<>> ->
            %% An empty value is as good as no header: it can name no session.
            logger:warning("Subscribe: missing x-yuzu-session-id header"),
            throw({grpc_error, {?GRPC_STATUS_INVALID_ARGUMENT,
                                <<"Missing x-yuzu-session-id header">>}});
        _ ->
            AgentPid = start_owner(SessionId, yuzu_gw_conn:key_from_stream(State)),
            stream_loop(Ref, State, AgentPid)
    end.

%% Take the pending registration of SessionId and start the owner of its
%% session, for the Subscribe stream on the connection ConnKey handled by this
%% process: the owner's pid, or a throw of the gRPC error.
%%
%% The start is recorded as soon as the pending row is taken, before anything
%% else is done for the session. The pending row holds one of the connection's
%% session slots, and so does the record of a start in flight
%% (yuzu_gw_registry:others_on_connection/3); the row cannot be taken and the
%% record written in one step, so between the two the session is in neither
%% table (the residual the manual lists under the per-connection session cap).
%%
%% Nothing is recorded for a session that has no pending row.
start_owner(SessionId, ConnKey) ->
    Key = make_ref(),
    try
        start_pending(Key, SessionId, ConnKey)
    after
        %% Decided, or never to be: the owner removes the record as soon as it
        %% is registered, this covers every other way out that this process
        %% lives to see (a handler stopped before it gets here leaves a record
        %% for the sweep: yuzu_gw_owner_admission).
        yuzu_gw_owner_admission:start_done(Key)
    end.

start_pending(Key, SessionId, ConnKey) ->
    case yuzu_gw_registry:take_pending(SessionId) of
        {error, registry_unavailable} ->
            logger:warning("Subscribe failed: registry_unavailable"),
            throw({grpc_error, {?GRPC_STATUS_INTERNAL,
                                <<"Internal: registry unavailable">>}});

        undefined ->
            logger:warning("Subscribe: no pending registration for session ~s",
                           [yuzu_gw_env:log_text(SessionId)]),
            throw({grpc_error, {?GRPC_STATUS_NOT_FOUND,
                                <<"No pending registration for session">>}});

        #{agent_id := AgentId, agent_info := AgentInfo,
          peer_addr := PeerAddr} = Pending ->

            %% First, so that the session holds its connection slot again.
            ok = yuzu_gw_owner_admission:start_begin(Key, SessionId, ConnKey, AgentId),

            %% register_req carries the verbatim RegisterRequest.
            %% maps:get/3 (not a match clause) so a pending entry
            %% written by a pre-upgrade Register still resolves.
            RegisterReq = maps:get(register_req, Pending, #{}),

            %% Spawn the agent process — it owns this stream.
            %% We pass stream_pid=self() so the agent process sends
            %% commands back to us via {send_command, Cmd} messages.
            %% conn_key is the connection carrying THIS Subscribe
            %% stream: the session is bound to it for the life of
            %% the agent process (heartbeat admission).
            Args = #{agent_id     => AgentId,
                     session_id   => SessionId,
                     stream_pid   => self(),
                     agent_info   => AgentInfo,
                     register_req => RegisterReq,
                     peer_addr    => PeerAddr,
                     conn_key     => ConnKey},

            %% The connection's session quota is asked before the agent
            %% process is started: a refusal then costs no process and
            %% no crash report. The registry asks again at the live
            %% insert, where the decision is made.
            case yuzu_gw_registry:session_admission(ConnKey, AgentId) of
                ok                     -> ok;
                {error, session_limit} -> throw(session_limit_error())
            end,

            case yuzu_gw_agent_sup:start_agent(Key, Args) of
                {ok, AgentPid} ->
                    AgentPid;

                {error, session_limit} ->
                    %% Counted and logged by the registry (one WARN per
                    %% second, naming only the cap).
                    throw(session_limit_error());

                {error, Reason} ->
                    logger:error("Failed to start agent process for ~s: ~p",
                                 [yuzu_gw_env:log_text(AgentId), Reason]),
                    throw({grpc_error, {?GRPC_STATUS_INTERNAL,
                                        <<"Internal: agent process start failed">>}})
            end
    end.

%% Subscribe stream loop: relay messages between the stream and the agent
%% process (its owner).
%%
%% Backpressure: before writing a command to the HTTP/2 stream, we check
%% our own message queue length. If it exceeds the threshold (configurable
%% via backpressure_threshold, default 1000), we emit a telemetry event
%% and skip the send to prevent unbounded mailbox growth under load.
%%
%% The owner (OWNER-RESTART, #5695). This process MONITORS its owner; it is
%% not linked to it, so the stream outlives an owner that crashes. The agent
%% supervisor restarts a crashed owner, and the new owner re-attaches: it sends
%% {yuzu_gw_owner_reattach, Dead, New, Alias} naming the owner this loop last
%% delivered to; the loop then delivers to New and answers {Alias, reattached}
%% (a re-attach naming any other process is answered {Alias, refused}). After
%% an abnormal owner exit the loop waits ?REATTACH_WAIT_MS for one, dropping
%% the agent's frames meanwhile (replies to commands the dead owner sent, which
%% nobody waits for any more), and then ends the stream so the agent
%% reconnects. An owner that ends `normal' or `shutdown' ends the stream at
%% once: it is not restarted. Without the monitor a stream whose owner died
%% relayed into the void until the agent's next heartbeat was refused.
-define(REATTACH_WAIT_MS, 5000).

stream_loop(Ref, State, AgentPid) ->
    relay(Ref, State, AgentPid, erlang:monitor(process, AgentPid)).

relay(Ref, State, AgentPid, Mon) ->
    receive
        {Ref, eos} ->
            %% Agent disconnected (gRPC stream closed by client).
            AgentPid ! stream_closed,
            ok;

        {Ref, DataFromAgent} ->
            %% Data from the agent (CommandResponse frame).
            AgentPid ! {stream_data, DataFromAgent},
            relay(Ref, State, AgentPid, Mon);

        {send_command, Cmd} ->
            %% Command from the agent gen_statem to send to the agent.
            %% Check backpressure before writing to stream.
            case check_backpressure() of
                ok ->
                    yuzu_grpc_stream:send(State, Cmd),
                    relay(Ref, State, AgentPid, Mon);
                {backpressure, QueueLen} ->
                    %% H13: Log and count dropped commands instead of dropping silently.
                    CmdId = maps:get(<<"command_id">>, Cmd,
                                     maps:get(command_id, Cmd, <<"unknown">>)),
                    logger:warning("Backpressure: dropping command ~s (queue_len=~B)",
                                   [CmdId, QueueLen]),
                    telemetry:execute([yuzu, gw, stream, command_dropped],
                                      #{count => 1},
                                      #{stream_pid => self(), queue_len => QueueLen,
                                        command_id => CmdId}),
                    relay(Ref, State, AgentPid, Mon)
            end;

        close_stream ->
            %% Agent process requested graceful disconnect.
            ok;

        {yuzu_gw_owner_reattach, AgentPid, New, Alias} ->
            %% A restarted owner, before this loop saw its predecessor's 'DOWN'
            %% (the two come from different processes, so in either order).
            reattach(Ref, State, Mon, New, Alias);

        {yuzu_gw_owner_reattach, _Other, _New, Alias} ->
            Alias ! {Alias, refused},
            relay(Ref, State, AgentPid, Mon);

        {'DOWN', Mon, process, AgentPid, Reason} ->
            case restarted(Reason) of
                true ->
                    await_owner(Ref, State, AgentPid,
                                erlang:monotonic_time(millisecond) + ?REATTACH_WAIT_MS);
                false ->
                    ok
            end
    end.

%% The owner is gone and its supervisor restarts it: wait for the new one.
await_owner(Ref, State, Dead, Deadline) ->
    receive
        {yuzu_gw_owner_reattach, Dead, New, Alias} ->
            reattach(Ref, State, undefined, New, Alias);
        {yuzu_gw_owner_reattach, _Other, _New, Alias} ->
            Alias ! {Alias, refused},
            await_owner(Ref, State, Dead, Deadline);
        {Ref, eos} ->
            ok;
        {Ref, _Orphaned} ->
            await_owner(Ref, State, Dead, Deadline);
        close_stream ->
            ok
    after max(0, Deadline - erlang:monotonic_time(millisecond)) ->
        ok
    end.

reattach(Ref, State, OldMon, New, Alias) ->
    case OldMon of
        undefined -> ok;
        _         -> erlang:demonitor(OldMon, [flush])
    end,
    Mon = erlang:monitor(process, New),
    Alias ! {Alias, reattached},
    relay(Ref, State, New, Mon).

%% The exits the agent supervisor restarts (its children are transient).
restarted(normal)          -> false;
restarted(shutdown)        -> false;
restarted({shutdown, _})   -> false;
restarted(_Abnormal)       -> true.

%% @doc Check if our message queue is too deep; emit telemetry if so.
check_backpressure() ->
    Threshold = application:get_env(yuzu_gw, backpressure_threshold, 1000),
    case process_info(self(), message_queue_len) of
        {message_queue_len, Len} when Len > Threshold ->
            telemetry:execute([yuzu, gw, stream, backpressure],
                              #{queue_len => Len},
                              #{stream_pid => self()}),
            {backpressure, Len};
        _ ->
            ok
    end.

%%--------------------------------------------------------------------
%% Heartbeat — buffer for batch upstream delivery
%%--------------------------------------------------------------------

%% Admitted only for a session this node holds, on the connection that
%% opened it (see yuzu_gw_heartbeat_admission). Every rejection is the same
%% NOT_FOUND "unknown session" the agent already recovers from by
%% re-registering; a rejected heartbeat is never queued.
heartbeat(Ctx, HeartbeatReq) ->
    SessionId = case is_map(HeartbeatReq) of
        true  -> maps:get(session_id, HeartbeatReq, undefined);
        false -> undefined
    end,
    case yuzu_gw_heartbeat_admission:admit(Ctx, SessionId) of
        ok ->
            yuzu_gw_heartbeat_buffer:queue_heartbeat(HeartbeatReq),

            %% Respond immediately — the agent doesn't need to wait for upstream ack.
            Response = #{
                acknowledged => true,
                server_time  => #{millis_epoch => erlang:system_time(millisecond)},
                pending_commands => []
            },
            {ok, Response, Ctx};
        rejected ->
            {grpc_error, {?GRPC_STATUS_NOT_FOUND, <<"unknown session">>}}
    end.

%%--------------------------------------------------------------------
%% ExecuteCommand — not used (Subscribe is the primary channel)
%%--------------------------------------------------------------------

execute_command(_CommandReq, _Stream) ->
    {grpc_error, {?GRPC_STATUS_UNIMPLEMENTED,
                  <<"Use Subscribe for command delivery">>}}.

%%--------------------------------------------------------------------
%% ReportInventory — admit, then proxy upstream
%%--------------------------------------------------------------------

%% Admitted like a heartbeat (yuzu_gw_heartbeat_admission:admit_inventory/2):
%% only for a session this node holds, on the connection bound to it, and
%% decided before any upstream permit is asked for, so a peer that never
%% registered cannot hold the inventory permits or their wait queue (nor keep
%% its decoded report alive in a queued runner). A refusal is the same
%% NOT_FOUND "unknown session" Heartbeat answers; the agent's daily-sync sender
%% treats any non-OK status as "retry next tick" without advancing its state,
%% and its heartbeat, on the same channel, re-registers it.
report_inventory(Ctx, InventoryReport) ->
    SessionId = case is_map(InventoryReport) of
        true  -> maps:get(session_id, InventoryReport, undefined);
        false -> undefined
    end,
    case yuzu_gw_heartbeat_admission:admit_inventory(Ctx, SessionId) of
        ok ->
            forward_inventory(Ctx, InventoryReport);
        rejected ->
            {grpc_error, {?GRPC_STATUS_NOT_FOUND, <<"unknown session">>}}
    end.

forward_inventory(Ctx, InventoryReport) ->
    case yuzu_gw_upstream:proxy_inventory(InventoryReport, upstream_opts(Ctx)) of
        {ok, Response} ->
            {ok, Response, Ctx};
        {error, Reason} when ?RETRYABLE(Reason) ->
            retryable_error(<<"Inventory report">>, Reason);
        {error, Reason} ->
            yuzu_gw_safe_call:warn_limited(inventory_failed,
                                           "Upstream ReportInventory failed: ~p", [Reason]),
            {grpc_error, {?GRPC_STATUS_INTERNAL,
                          iolist_to_binary(
                              io_lib:format("Upstream inventory report failed: ~p", [Reason]))}}
    end.

%%--------------------------------------------------------------------
%% Internal
%%--------------------------------------------------------------------

%% The options of a proxied call: the handler's deadline, so the call upstream,
%% and any wait for a permit before it, ends before the agent stops waiting. The
%% stream handler ends the handler at yuzu_grpc_stream_h:deadline_ms/1 of the
%% agent's grpc-timeout, counted from when it armed the timer; counting from now
%% instead leans late by the request-receive time, which the upstream's own
%% margin (DEADLINE_MARGIN_MS) covers. No usable header: the upstream's default
%% budget applies.
upstream_opts(Ctx) ->
    case yuzu_grpc_frame:parse_timeout(maps:get(<<"grpc-timeout">>, yuzu_grpc:headers(Ctx),
                                                undefined)) of
        {ok, Ms} -> #{deadline => erlang:monotonic_time(millisecond)
                                  + yuzu_grpc_stream_h:deadline_ms(Ms)};
        _        -> #{}
    end.

%% A refusal that means "try again later", answered UNAVAILABLE (the retryable
%% gRPC status the agent backs off on) with a fixed message per reason:
%%   circuit_open  the server is unreachable (the breaker is open)
%%   overloaded    every permit is held and the wait queue is full, or too long to
%%                 serve the caller in time
%%   deadline      the agent's deadline passed while it waited for a permit
%%   stopping      this gateway is stopping (planned)
%%   upstream_unavailable  the upstream client or its regulator is not running
%%                 (restarting under its supervisor; no RPC was made)
%% Not logged per request: the regulator counts them
%% (yuzu_gw_upstream_permit_refused_total), the breaker logs its own moves, and
%% a restarting upstream client is logged by its supervisor.
retryable_error(What, Reason) ->
    Why = case Reason of
              circuit_open -> <<"the server is unreachable">>;
              overloaded   -> <<"the gateway is busy">>;
              deadline     -> <<"the gateway could not reach the server in time">>;
              stopping     -> <<"the gateway is stopping">>;
              upstream_unavailable -> <<"the gateway's upstream client is restarting">>
          end,
    {grpc_error, {?GRPC_STATUS_UNAVAILABLE, <<What/binary, " not forwarded: ", Why/binary,
                                              "; retry">>}}.

hinted({grpc_error, Error}, Trailers) when map_size(Trailers) =:= 0 ->
    {grpc_error, Error};
hinted({grpc_error, Error}, Trailers) ->
    {grpc_error, Error, Trailers}.

%% The answer to a session refused by the per-connection quota: UNAVAILABLE, the
%% retryable status (the agent backs off and registers again; the quota frees as
%% the connection's other sessions end). No request in it, and no id.
session_limit_error() ->
    {grpc_error, {?GRPC_STATUS_UNAVAILABLE,
                  <<"Too many agent sessions on this connection">>}}.

%% The bound of ?MAX_AGENT_ID_BYTES, on the id as the request carries it, before
%% any fallback: a missing `info', a missing id and a value that is not a binary
%% are all "empty" (a request that came off the wire always has the id, <<>> when
%% the agent sent none; only a hand built request can lack it). Returns the size
%% to report (0 for a value that is not a binary).
check_agent_id(RegisterReq) when is_map(RegisterReq) ->
    Info = maps:get(info, RegisterReq, maps:get(<<"info">>, RegisterReq, #{})),
    Raw = case is_map(Info) of
              true  -> maps:get(<<"agent_id">>, Info, maps:get(agent_id, Info, undefined));
              false -> undefined
          end,
    case Raw of
        Id when is_binary(Id), byte_size(Id) >= 1, byte_size(Id) =< ?MAX_AGENT_ID_BYTES ->
            ok;
        Id when is_binary(Id) ->
            {refused, byte_size(Id)};
        _NotABinary ->
            {refused, 0}
    end;
check_agent_id(_NotAMap) ->
    {refused, 0}.

%% The id as a log and registry key once the bound has passed. The fallback is
%% only reachable for an `info' without the id, which check_agent_id/1 refuses.
extract_agent_id(AgentInfo) ->
    maps:get(<<"agent_id">>, AgentInfo,
             maps:get(agent_id, AgentInfo, <<"unknown">>)).
