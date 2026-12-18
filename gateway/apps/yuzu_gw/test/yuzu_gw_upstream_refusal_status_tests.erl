%%%-------------------------------------------------------------------
%%% @doc What the agent is told when the gateway refuses a Register or an
%%% inventory report itself, and the deadline it hands upstream.
%%%
%%% A refusal that says "try again" (the breaker is open, the permit queue is
%%% full, the caller ran out of time waiting, the gateway is stopping) is
%%% UNAVAILABLE, the retryable gRPC status the agent backs off on; and the
%%% agent's own grpc-timeout bounds the upstream call.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_upstream_refusal_status_tests).
-include_lib("eunit/include/eunit.hrl").
-include("../src/yuzu_grpc.hrl").

-define(ENV_KEYS, [upstream_register_concurrency, upstream_register_queue_max,
                   circuit_breaker_failure_threshold, circuit_breaker_reset_timeout_ms,
                   circuit_breaker_max_reset_timeout_ms, upstream_call_timeout_ms,
                   register_retry_hint_ms]).

refusal_status_test_() ->
    {foreach,
     fun setup/0,
     fun cleanup/1,
     [{timeout, 30, {"Register with the breaker open is UNAVAILABLE",
                     fun register_circuit_open_is_unavailable/0}},
      {timeout, 30, {"inventory with the breaker open is UNAVAILABLE",
                     fun inventory_circuit_open_is_unavailable/0}},
      {timeout, 30, {"Register refused by a full permit queue is UNAVAILABLE",
                     fun register_overloaded_is_unavailable/0}},
      {timeout, 30, {"Register refused for the length of the queue names its turn",
                     fun register_wait_too_long_names_the_turn/0}},
      {timeout, 30, {"Register refused by a stopping gateway carries no delay",
                     fun register_while_stopping_has_no_delay/0}},
      {timeout, 30, {"the agent's grpc-timeout bounds the upstream Register",
                     fun register_carries_the_agent_deadline/0}},
      {timeout, 30, {"Register and inventory with the upstream client not running are UNAVAILABLE",
                     fun upstream_not_running_is_unavailable/0}}]}.

setup() ->
    {ok, _} = application:ensure_all_started(telemetry),
    Prev = yuzu_gw_test_upstream:save_env(?ENV_KEYS),
    yuzu_gw_test_registry:ensure(),
    yuzu_gw_test_upstream:stop_upstream(),
    catch meck:unload(yuzu_grpc_client),
    ok = meck:new(yuzu_grpc_client, [non_strict, no_link]),
    Prev.

cleanup(Prev) ->
    yuzu_gw_test_upstream:stop_upstream(),
    catch meck:unload(yuzu_grpc_client),
    yuzu_gw_test_upstream:restore_env(Prev),
    ok.

register_circuit_open_is_unavailable() ->
    trip(),
    Refused = fun() -> yuzu_gw_agent_service:register(ctx(#{}), req(<<"a1">>)) end,
    %% With the time to stay away: 5 to 15 s by default, not the same for all.
    Delays = [begin
                  {grpc_error, {?GRPC_STATUS_UNAVAILABLE, _}, Trailers} = Refused(),
                  retry_after(Trailers)
              end || _ <- lists:seq(1, 50)],
    ?assert(lists:min(Delays) > 5000),
    ?assert(lists:max(Delays) =< 15000),
    ?assert(length(lists:usort(Delays)) > 10),
    %% 0 sends no field.
    application:set_env(yuzu_gw, register_retry_hint_ms, 0),
    ?assertMatch({grpc_error, {?GRPC_STATUS_UNAVAILABLE, _}}, Refused()).

%% Another gateway can take the agent now, so it is not told to stay away.
register_while_stopping_has_no_delay() ->
    _ = yuzu_gw_test_upstream:start_upstream(),
    ok = yuzu_gw_upstream_regulator:refuse_all(),
    ?assertMatch({grpc_error, {?GRPC_STATUS_UNAVAILABLE, _}},
                 yuzu_gw_agent_service:register(ctx(#{}), req(<<"a6">>))).

%% The queue is too long for this agent: it is told the turn the regulator gave it.
register_wait_too_long_names_the_turn() ->
    ok = meck:expect(yuzu_grpc_client, unary, fun(_, _, _, _, _) -> error(no_rpc_expected) end),
    _ = yuzu_gw_test_upstream:start_upstream(),
    ok = meck:new(yuzu_gw_upstream_regulator, [passthrough, no_link]),
    try
        ok = meck:expect(yuzu_gw_upstream_regulator, ask,
                         fun(register, _) -> {error, {overloaded, 12345}} end),
        Refused = fun() -> yuzu_gw_agent_service:register(ctx(#{}), req(<<"a5">>)) end,
        {grpc_error, {?GRPC_STATUS_UNAVAILABLE, _}, Trailers} = Refused(),
        ?assertEqual(12345, retry_after(Trailers)),
        application:set_env(yuzu_gw, register_retry_hint_ms, 0),
        ?assertMatch({grpc_error, {?GRPC_STATUS_UNAVAILABLE, _}}, Refused())
    after
        meck:unload(yuzu_gw_upstream_regulator)
    end.

inventory_circuit_open_is_unavailable() ->
    trip(),
    with_held_session(<<"a1">>, fun(Session) ->
        ?assertMatch({grpc_error, {?GRPC_STATUS_UNAVAILABLE, _}},
                     yuzu_gw_agent_service:report_inventory(ctx(#{}),
                                                            #{session_id => Session}))
    end).

register_overloaded_is_unavailable() ->
    application:set_env(yuzu_gw, upstream_register_concurrency, 1),
    application:set_env(yuzu_gw, upstream_register_queue_max, 0),
    Test = self(),
    ok = meck:expect(yuzu_grpc_client, unary,
                     fun(_, _, _, _, _) ->
                         Test ! {held, self()},
                         receive go -> ok after 10000 -> ok end,
                         {ok, #{session_id => <<"s">>}, #{}}
                     end),
    _ = yuzu_gw_test_upstream:start_upstream(),
    _ = spawn(fun() -> yuzu_gw_upstream:proxy_register(req(<<"hold">>)) end),
    Rpc = receive {held, P} -> P after 5000 -> error(no_hold) end,
    ?assertMatch({grpc_error, {?GRPC_STATUS_UNAVAILABLE, _}, _},
                 yuzu_gw_agent_service:register(ctx(#{}), req(<<"a2">>))),
    Rpc ! go.

register_carries_the_agent_deadline() ->
    Test = self(),
    ok = meck:expect(yuzu_grpc_client, unary,
                     fun(_, _, _, _, Opts) ->
                         Test ! {opts, Opts},
                         {ok, #{session_id => <<"s-deadline">>}, #{}}
                     end),
    _ = yuzu_gw_test_upstream:start_upstream(),
    _ = yuzu_gw_agent_service:register(ctx(#{<<"grpc-timeout">> => <<"900m">>}), req(<<"a3">>)),
    Opts = receive {opts, O} -> O after 5000 -> error(no_rpc) end,
    %% 900 ms less the stream handler's margin (yuzu_grpc_stream_h:deadline_ms/1:
    %% 90 ms) less the upstream's own 200 ms: at most 610 ms reaches the server.
    ?assertEqual(810, yuzu_grpc_stream_h:deadline_ms(900)),
    ?assert(maps:get(timeout, Opts) =< 610).

%% The upstream client restarting (its supervisor brings it back) is a refusal
%% to retry, not an internal error: the agent is told UNAVAILABLE, like the
%% other gateway-side refusals, and no RPC is made.
upstream_not_running_is_unavailable() ->
    ok = meck:expect(yuzu_grpc_client, unary, fun(_, _, _, _, _) -> error(no_rpc_expected) end),
    ?assertEqual(undefined, whereis(yuzu_gw_upstream)),
    ?assertMatch({error, upstream_unavailable}, yuzu_gw_upstream:proxy_register(req(<<"a4">>))),
    ?assertMatch({grpc_error, {?GRPC_STATUS_UNAVAILABLE, _}, _},
                 yuzu_gw_agent_service:register(ctx(#{}), req(<<"a4">>))),
    with_held_session(<<"a4">>, fun(Session) ->
        ?assertMatch({grpc_error, {?GRPC_STATUS_UNAVAILABLE, _}},
                     yuzu_gw_agent_service:report_inventory(ctx(#{}),
                                                            #{session_id => Session}))
    end),
    ?assertEqual(0, meck:num_calls(yuzu_grpc_client, unary, '_')).

%%--------------------------------------------------------------------

trip() ->
    yuzu_gw_test_upstream:set_breaker_env(1),
    ok = meck:expect(yuzu_grpc_client, unary, fun(_, _, _, _, _) -> {error, econnrefused} end),
    _ = yuzu_gw_test_upstream:start_upstream(),
    yuzu_gw_test_upstream:trip_breaker(req(<<"trip">>), 1).

retry_after(Trailers) ->
    Name = yuzu_gw_retry_hint:trailer_name(),
    ?assertEqual([Name], maps:keys(Trailers)),
    ?assertEqual(Trailers, yuzu_grpc_frame:normalize_extra_trailers(Trailers)),
    binary_to_integer(maps:get(Name, Trailers)).

req(Id) -> #{info => #{agent_id => Id}}.

%% An inventory report is forwarded only for a session held on the calling
%% connection (#5695): hold one, pending, on this process (the conn pid ctx/1
%% puts in the call), for the duration of Fun.
with_held_session(AgentId, Fun) ->
    Session = <<"inv-", AgentId/binary>>,
    ok = yuzu_gw_registry:store_pending(Session, #{agent_id => AgentId, conn_key => self()}),
    try Fun(Session)
    after _ = yuzu_gw_registry:take_pending(Session)
    end.

ctx(Headers) ->
    yuzu_grpc:new_ctx(Headers, self(), {{127, 0, 0, 1}, 1}, {{127, 0, 0, 1}, transport}, undefined).
