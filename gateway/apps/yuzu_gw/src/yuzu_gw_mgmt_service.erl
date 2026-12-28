%%%-------------------------------------------------------------------
%%% @doc Operator-facing gRPC service — implements ManagementService.
%%%
%%% Serves commands from dashboards and CLI tools. Every operation is
%%% handled entirely by the gateway (which knows connected agents) —
%%% nothing on this plane reaches the upstream C++ server or its RBAC.
%%%
%%% - SendCommand: fans out via yuzu_gw_router
%%% - ListAgents:  answered from ETS routing table
%%% - GetAgent:    answered from agent process state
%%% - WatchEvents: gateway-native lifecycle event stream
%%% - QueryInventory: answered from the local registry
%%%
%%% AUTHORIZATION lives at the listener, not here: none of these handlers
%%% inspects the caller, so the :50063 listener's `auth_fun'
%%% (yuzu_gw_authz:check_mgmt_peer/1, #1422), which yuzu_grpc_stream_h runs on
%%% the peer certificate before a handler exists, is the ONLY gate between an
%%% mTLS-admitted peer and fleet-wide command fan-out. A new listener
%%% serving this module MUST wire that auth_fun; the yuzu_gw_app boot
%%% guard refuses a non-loopback management_pb listener without it.
%%%
%%% Handler contract (yuzu_grpc_runner): a unary function is called as
%%% `F(Ctx, Request)' and returns `{ok, Response}' or `{grpc_error, {Status,
%%% Message}}'; a server-streaming function as `F(Request, Stream)' and returns
%%% `ok' or `{grpc_error, {Status, Message}}'. Any other return is INTERNAL.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_mgmt_service).

%% service callbacks (yuzu_grpc_runner)
-export([send_command/2,
         list_agents/2,
         get_agent/2,
         watch_events/2,
         query_inventory/2]).

-export([json_escape/1]).

-ifdef(TEST).
-export([max_send_command_response_bytes/0]).
-endif.

-include("yuzu_grpc.hrl").

%% The largest ENCODED SendCommandResponse (the protobuf message, without the
%% 5-byte gRPC frame prefix) this handler sends on the SendCommand stream.
%% 4,194,304 bytes is the gRPC default maximum RECEIVE message size, the limit a
%% server built before it raised its management-channel receive limit enforces:
%% gRPC C++ refuses a message whose length is GREATER than the limit, so a
%% message of exactly this size is accepted. One message over it ends the WHOLE
%% stream with RESOURCE_EXHAUSTED on such a server, losing every other agent's
%% answer in the batch (up to 1000 agents per SendCommand). The agent listener
%% admits a CommandResponse of up to its own max_message_bytes (4 MiB by
%% default), and wrapping it with the agent id adds tens of bytes, so an agent
%% can produce a frame over this limit. Such a frame is never sent: it is
%% replaced by a per-agent FAILURE (see forward/4).
-define(MAX_SEND_COMMAND_RESPONSE_BYTES, 4194304).
-define(SEND_COMMAND_RESPONSE, 'yuzu.server.v1.SendCommandResponse').

%%--------------------------------------------------------------------
%% SendCommand — fan out to agents, stream responses back
%%--------------------------------------------------------------------

send_command(Request, Stream) ->
    AgentIds = maps:get(agent_ids, Request,
                        maps:get(<<"agent_ids">>, Request, [])),
    CommandReq = maps:get(command, Request,
                          maps:get(<<"command">>, Request, #{})),
    TimeoutS = maps:get(timeout_seconds, Request,
                        maps:get(<<"timeout_seconds">>, Request, 300)),

    %% HA WS-4 4.3 (Fable pre-implementation review, finding 1a): captured
    %% ONCE here (one fanout has exactly one command_id, shared by every
    %% target) and threaded through to stream_responses/3, which stamps it
    %% on a command_error-derived response below. Previously that response
    %% carried a hardcoded command_id => <<>>, which the core-side server
    %% could not correlate to any tracked execution (an empty command id
    %% resolved to no execution; the server now labels it ~unverified) — an
    %% agent-not-connected-on-this-cluster error was
    %% therefore invisible end-to-end: no tracker terminal, an orphan
    %% response-store row, and forward_gateway_pending's own metric recorded
    %% it as "ok" (Finish() still returns OK for a streamed error response).
    %% Multi-cluster fan-out makes this exact case — an agent not connected
    %% on the cluster core just dialed — the PRIMARY signal of a stale/wrong
    %% cluster resolution, so it must be correlatable, not silently eaten.
    CommandId = maps:get(command_id, CommandReq,
                         maps:get(<<"command_id">>, CommandReq, <<>>)),

    Opts = #{timeout_seconds => TimeoutS},
    case yuzu_gw_router:send_command(AgentIds, CommandReq, Opts) of
        {ok, FanoutRef} ->
            %% Stream responses back to the operator as they arrive.
            stream_responses(Stream, FanoutRef, CommandId);

        {error, router_unavailable} ->
            %% The router is not running or did not answer: transient, so
            %% UNAVAILABLE (a client may retry). yuzu_gw_safe_call has already
            %% logged one rate-limited WARN naming only the class of the exit
            %% (noproc, timeout, other): the request is never logged.
            {grpc_error, {?GRPC_STATUS_UNAVAILABLE, <<"Command router unavailable">>}};

        {error, Reason} ->
            {grpc_error, {?GRPC_STATUS_INTERNAL,
                          iolist_to_binary(io_lib:format("Fanout failed: ~p", [Reason]))}}
    end.

%%--------------------------------------------------------------------
%% ListAgents — answered entirely from the gateway's ETS table
%%--------------------------------------------------------------------

list_agents(Ctx, Request) ->
    Limit  = maps:get(limit, Request, maps:get(<<"limit">>, Request, 100)),
    Cursor = maps:get(cursor, Request, maps:get(<<"cursor">>, Request, undefined)),

    EffectiveLimit = case Limit of
        N when is_integer(N), N > 0, N =< 1000 -> N;
        _ -> 100
    end,

    {Agents, NextCursor} = yuzu_gw_registry:list_agents(EffectiveLimit, Cursor),

    Summaries = lists:map(fun(#{agent_id := Id} = A) ->
        #{agent_id  => Id,
          hostname  => maps:get(hostname, A, <<>>),
          online    => true,
          last_seen => #{millis_epoch => maps:get(connected_at, A, 0)}}
    end, Agents),

    Response = #{
        agents      => Summaries,
        next_cursor => case NextCursor of undefined -> <<>>; C -> C end
    },
    {ok, Response, Ctx}.

%%--------------------------------------------------------------------
%% GetAgent — query the agent process directly
%%--------------------------------------------------------------------

get_agent(Ctx, Request) ->
    AgentId = maps:get(agent_id, Request,
                       maps:get(<<"agent_id">>, Request, undefined)),

    case yuzu_gw_registry:lookup(AgentId) of
        {ok, Pid} ->
            %% GOVERNANCE FINDING (external PR review): `lookup/1`'s cross-node
            %% `pg` fallback (`lookup_remote/1`, HA WS-4 4.3a) never verifies a
            %% REMOTE member's liveness — it trusts `pg`'s own asynchronous
            %% cleanup (see that function's doc comment). A stale pid reaching
            %% here therefore makes `gen_statem:call/3` below raise
            %% `exit({noproc, _})` (dead process) or `exit({nodedown, _})` /
            %% `exit({noconnection, _})` (node genuinely disconnected) instead
            %% of returning `{error, _}` — uncaught, that would crash this
            %% request handler instead of reaching either `case`
            %% branch below. The router's fire-and-forget dispatch path
            %% self-heals the same staleness via the 300s `fanout_timeout`;
            %% this synchronous RPC has no such fallback and must map it to
            %% the same NOT_FOUND response the `error` branch already
            %% produces for "never was connected".
            try yuzu_gw_agent:get_info(Pid) of
                {ok, Info} ->
                    Plugins = [#{name => P} || P <- maps:get(plugins, Info, [])],
                    Response = #{
                        summary => #{agent_id     => AgentId,
                                     hostname     => maps:get(hostname, Info, <<>>),
                                     online       => true,
                                     last_seen    => #{millis_epoch =>
                                                       maps:get(connected_at, Info, 0)}},
                        plugins => Plugins
                    },
                    {ok, Response, Ctx};
                {error, Reason} ->
                    {grpc_error, {?GRPC_STATUS_INTERNAL,
                                  iolist_to_binary(
                                      io_lib:format("Agent query failed: ~p", [Reason]))}}
            catch
                exit:{noproc, _} ->
                    {grpc_error, {?GRPC_STATUS_NOT_FOUND, <<"Agent not connected">>}};
                exit:{Reason, _} when Reason =:= nodedown; Reason =:= noconnection ->
                    {grpc_error, {?GRPC_STATUS_NOT_FOUND, <<"Agent not connected">>}}
            end;
        error ->
            {grpc_error, {?GRPC_STATUS_NOT_FOUND, <<"Agent not connected">>}}
    end.

%%--------------------------------------------------------------------
%% WatchEvents — stream agent lifecycle events
%%--------------------------------------------------------------------

watch_events(Request, Stream) ->
    FilterIds = maps:get(agent_ids, Request,
                         maps:get(<<"agent_ids">>, Request, [])),
    %% Join the watcher group so agent processes can find us.
    pg:join(yuzu_gw, event_watchers, self()),
    watch_event_loop(Stream, FilterIds).

%%--------------------------------------------------------------------
%% QueryInventory — return agents connected to this gateway instance
%%--------------------------------------------------------------------

query_inventory(Ctx, Request) ->
    ReqAgentId = maps:get(agent_id, Request,
                           maps:get(<<"agent_id">>, Request, <<>>)),
    Plugin     = maps:get(plugin, Request,
                           maps:get(<<"plugin">>, Request, <<>>)),

    %% Fetch all connected agents from this gateway's ETS table.
    {AllAgents, _} = yuzu_gw_registry:list_agents(10000, undefined),

    %% Filter by agent_id if specified.
    Agents1 = case ReqAgentId of
        <<>> -> AllAgents;
        _    -> [A || A <- AllAgents, maps:get(agent_id, A) =:= ReqAgentId]
    end,

    %% Filter by plugin if specified.
    Agents2 = case Plugin of
        <<>> -> Agents1;
        _    -> [A || A <- Agents1, lists:member(Plugin, maps:get(plugins, A, []))]
    end,

    %% Build plugin_data: agent_id => JSON-encoded agent summary (as bytes).
    PluginData = maps:from_list([
        {maps:get(agent_id, A), agent_to_json(A)}
        || A <- Agents2
    ]),

    Now = erlang:system_time(millisecond),
    {ok, #{agent_id     => ReqAgentId,
           plugin_data  => PluginData,
           collected_at => #{millis_epoch => Now}}, Ctx}.

%%%===================================================================
%%% Internal
%%%===================================================================

%% Loop receiving agent lifecycle events and streaming them to the operator.
%% FilterIds = [] means all agents; otherwise only matching agent_ids are sent.
watch_event_loop(Stream, FilterIds) ->
    receive
        {agent_event, #{agent_id := AgentId} = Event} ->
            ShouldSend = case FilterIds of
                []  -> true;
                Ids -> lists:member(AgentId, Ids)
            end,
            case ShouldSend of
                true  -> yuzu_grpc_stream:send(Stream, Event);
                false -> ok
            end,
            watch_event_loop(Stream, FilterIds);
        stop_watching ->
            pg:leave(yuzu_gw, event_watchers, self()),
            ok
    after 86400000 ->
        pg:leave(yuzu_gw, event_watchers, self()),
        ok
    end.

%% Encode an agent summary (from the ETS-derived map) as a JSON binary.
agent_to_json(Agent) ->
    AgentId   = json_escape(maps:get(agent_id, Agent, <<>>)),
    SessionId = json_escape(maps:get(session_id, Agent, <<>>)),
    Node      = json_escape(atom_to_binary(maps:get(node, Agent, node()), utf8)),
    ConnAt    = maps:get(connected_at, Agent, 0),
    Plugins   = maps:get(plugins, Agent, []),
    PluginsJson = iolist_to_binary(
        [<<"[">>,
         lists:join(<<",">>, [<<$", (json_escape(P))/binary, $">> || P <- Plugins]),
         <<"]">>]),
    iolist_to_binary(io_lib:format(
        "{\"agent_id\":\"~s\",\"session_id\":\"~s\",\"node\":\"~s\","
        "\"connected_at\":~b,\"plugins\":~s}",
        [AgentId, SessionId, Node, ConnAt, PluginsJson]
    )).

%% @doc Escape a binary string for safe inclusion in JSON output.
-spec json_escape(binary()) -> binary().
json_escape(Bin) when is_binary(Bin) ->
    json_escape_chars(Bin, <<>>).

json_escape_chars(<<>>, Acc) ->
    Acc;
json_escape_chars(<<$", Rest/binary>>, Acc) ->
    json_escape_chars(Rest, <<Acc/binary, $\\, $">>);
json_escape_chars(<<$\\, Rest/binary>>, Acc) ->
    json_escape_chars(Rest, <<Acc/binary, $\\, $\\>>);
json_escape_chars(<<$\n, Rest/binary>>, Acc) ->
    json_escape_chars(Rest, <<Acc/binary, $\\, $n>>);
json_escape_chars(<<$\r, Rest/binary>>, Acc) ->
    json_escape_chars(Rest, <<Acc/binary, $\\, $r>>);
json_escape_chars(<<$\t, Rest/binary>>, Acc) ->
    json_escape_chars(Rest, <<Acc/binary, $\\, $t>>);
json_escape_chars(<<C, Rest/binary>>, Acc) when C < 16#20 ->
    Hex = list_to_binary(io_lib:format("\\u~4.16.0b", [C])),
    json_escape_chars(Rest, <<Acc/binary, Hex/binary>>);
json_escape_chars(<<C, Rest/binary>>, Acc) ->
    json_escape_chars(Rest, <<Acc/binary, C>>).

%% Stream command responses back to the operator until fanout completes.
%% Server-streaming: every message is encoded here, checked against
%% ?MAX_SEND_COMMAND_RESPONSE_BYTES and sent with
%% yuzu_grpc_stream:send_encoded/2; the call ends when this returns.
%% CommandId (HA WS-4 4.3): stamped on a command_error-derived response —
%% see send_command/2's comment.
%%
%% One agent's frame must never end the stream for its batch-mates (one
%% SendCommand carries up to 1000 agents, and the server holds a forwarding
%% worker until the stream ends). A frame that encodes over the limit
%% (`frame_too_large') or does not encode at all (`frame_unencodable': an
%% agent can send a string field that is not UTF-8, which the agent-side
%% decode accepts and the re-encode refuses) is REPLACED by one FAILURE for
%% that agent (refused_response/3) and the agent is CLOSED on this stream:
%% every later frame and error of that agent in this fanout is dropped. This
%% holds whether the refused frame was terminal or RUNNING: a RUNNING frame
%% that cannot be sent is the end of that agent's answer as far as the server
%% is concerned, and dropping the rest means the server sees exactly ONE
%% terminal for the agent (the FAILURE), never a FAILURE followed by a later
%% SUCCESS. The router's completion count is not touched here: it still counts
%% the agent's own terminal (or disconnect), so the stream ends when it would
%% have; a router notified from here as well would count that agent twice and
%% end the fanout before its other agents had answered.
stream_responses(Stream, FanoutRef, CommandId) ->
    stream_responses(Stream, FanoutRef, CommandId, #{closed => #{}, refused => #{}}).

stream_responses(Stream, FanoutRef, CommandId, #{closed := Closed} = Loop) ->
    receive
        {command_response, FanoutRef, AgentId, _Response} when is_map_key(AgentId, Closed) ->
            stream_responses(Stream, FanoutRef, CommandId, Loop);

        {command_response, FanoutRef, AgentId, Response} ->
            Msg = #{agent_id => AgentId, response => Response},
            Loop2 = forward(Stream, CommandId, Msg, Loop),
            stream_responses(Stream, FanoutRef, CommandId, Loop2);

        {command_error, FanoutRef, AgentId, _Reason} when is_map_key(AgentId, Closed) ->
            stream_responses(Stream, FanoutRef, CommandId, Loop);

        {command_error, FanoutRef, AgentId, Reason} ->
            ErrorResp = #{agent_id => AgentId,
                          response => #{command_id => CommandId,
                                        status     => 'FAILURE',
                                        output     => iolist_to_binary(
                                            io_lib:format("~p", [Reason])),
                                        exit_code  => -1}},
            Loop2 = forward(Stream, CommandId, ErrorResp, Loop),
            stream_responses(Stream, FanoutRef, CommandId, Loop2);

        {fanout_complete, FanoutRef, _Summary} ->
            log_refused(CommandId, Loop),
            %% Normal return: the runner ends the call with status 0.
            ok
    after 600000 ->
        log_refused(CommandId, Loop),
        %% Safety timeout: 10 minutes max per fanout.
        yuzu_grpc_stream:error(?GRPC_STATUS_DEADLINE_EXCEEDED, <<"Fanout timed out">>)
    end.

%% Encode one SendCommandResponse and send it, or, when it cannot be sent
%% (see stream_responses/4), send the agent's FAILURE instead and close the
%% agent on this stream.
forward(Stream, CommandId, #{agent_id := AgentId} = Msg, Loop) ->
    case encode_bounded(Msg) of
        {ok, Encoded} ->
            _ = yuzu_grpc_stream:send_encoded(Stream, Encoded),
            Loop;
        {error, Why} ->
            #{closed := Closed, refused := Refused} = Loop,
            case encode_bounded(refused_response(AgentId, CommandId, Why)) of
                {ok, Failure} -> _ = yuzu_grpc_stream:send_encoded(Stream, Failure);
                %% Only an agent id that is not UTF-8 gets here: it came from
                %% the server's own request, so nothing can be sent for it.
                {error, _} -> ok
            end,
            Loop#{closed := Closed#{AgentId => true},
                  refused := maps:update_with(Why, fun(N) -> N + 1 end, 1, Refused)}
    end.

-spec encode_bounded(map()) -> {ok, binary()} | {error, frame_too_large | frame_unencodable}.
encode_bounded(Msg) ->
    %% The exception is not logged or returned: it can carry the frame.
    try management_pb:encode_msg(Msg, ?SEND_COMMAND_RESPONSE) of
        Encoded when byte_size(Encoded) =< ?MAX_SEND_COMMAND_RESPONSE_BYTES ->
            {ok, Encoded};
        _TooLarge ->
            {error, frame_too_large}
    catch
        error:_ -> {error, frame_unencodable}
    end.

%% The FAILURE that replaces an agent's frame that cannot be sent: the
%% request's command id (the agent's frame matched it to be forwarded at all),
%% exit code -1, and the reason as output and error code. The output is never
%% `not_connected' or `agent_disconnected', which the server reads as a
%% routing outcome rather than the agent's answer.
refused_response(AgentId, CommandId, Why) ->
    Code = atom_to_binary(Why, utf8),
    #{agent_id => AgentId,
      response => #{command_id => CommandId,
                    status     => 'FAILURE',
                    output     => Code,
                    exit_code  => -1,
                    error      => #{code => Code, message => refused_message(Why)}}}.

refused_message(frame_too_large) ->
    <<"the agent's response does not fit the ",
      (integer_to_binary(?MAX_SEND_COMMAND_RESPONSE_BYTES))/binary,
      "-byte management message limit">>;
refused_message(frame_unencodable) ->
    <<"the agent's response could not be encoded (a string field is not UTF-8)">>.

%% One line per SendCommand that refused any frame, counts only.
log_refused(_CommandId, #{refused := Refused}) when map_size(Refused) =:= 0 ->
    ok;
log_refused(CommandId, #{refused := Refused}) ->
    logger:warning("SendCommand ~s: agent response frames replaced by a FAILURE: ~p",
                   [yuzu_gw_env:log_text(CommandId), Refused]).

-ifdef(TEST).
max_send_command_response_bytes() -> ?MAX_SEND_COMMAND_RESPONSE_BYTES.
-endif.
