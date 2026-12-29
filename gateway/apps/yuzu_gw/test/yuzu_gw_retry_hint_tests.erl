%%%-------------------------------------------------------------------
%%% @doc The retry delay on a load-shedding refusal (yuzu_gw_retry_hint): the
%%% trailer field and its value, the delay for a backlog, and the setting.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_retry_hint_tests).
-include_lib("eunit/include/eunit.hrl").

-define(KEY, register_retry_hint_ms).

hint_test_() ->
    {foreach,
     fun() ->
             Prev = application:get_env(yuzu_gw, ?KEY),
             application:unset_env(yuzu_gw, ?KEY),
             Prev
     end,
     fun(undefined) -> application:unset_env(yuzu_gw, ?KEY);
        ({ok, V})   -> application:set_env(yuzu_gw, ?KEY, V)
     end,
     [{"the field is one trailer with a decimal value, never above 300 s",
       fun trailer_field/0},
      {"the delay is the setting at the bound and grows with the starts past it",
       fun delay_for_a_backlog/0},
      {"the setting: 0 sends nothing, an invalid value reads as the default",
       fun setting/0}]}.

trailer_field() ->
    %% The agent's side of this name and of the 300 s cap is pinned by
    %% tests/unit/test_reconnect_backoff.cpp.
    Name = yuzu_gw_retry_hint:trailer_name(),
    ?assertEqual(<<"x-yuzu-retry-after-ms">>, Name),
    ?assertEqual(#{Name => <<"5000">>}, yuzu_gw_retry_hint:trailers(5000)),
    ?assertEqual(#{Name => <<"1">>}, yuzu_gw_retry_hint:trailers(1)),
    ?assertEqual(#{Name => <<"300000">>}, yuzu_gw_retry_hint:trailers(300000)),
    ?assertEqual(#{Name => <<"300000">>}, yuzu_gw_retry_hint:trailers(300001)),
    ?assertEqual(#{}, yuzu_gw_retry_hint:trailers(0)),
    ?assertEqual(#{}, yuzu_gw_retry_hint:trailers(-5)),
    ?assertEqual(#{}, yuzu_gw_retry_hint:trailers(undefined)),
    %% The gRPC layer sends it as it is.
    Fields = yuzu_gw_retry_hint:trailers(5000),
    ?assertEqual(Fields, yuzu_grpc_frame:normalize_extra_trailers(Fields)),
    %% Whatever delay it is asked for, the bytes are decimal digits and nothing
    %% else, and the number is at most 300000: a gRPC C++ client fails the
    %% whole call (INTERNAL instead of the refusal) on a value of the standard
    %% field that is not an integer. This holds whichever field name is used.
    [begin
         Sent = yuzu_gw_retry_hint:trailers(Ms),
         ?assertEqual(1, map_size(Sent)),
         [Value] = maps:values(Sent),
         assert_wire_value(Value)
     end || Ms <- [1, 7, 999, 5000, 299999, 300000, 300001, 1 bsl 40, 1 bsl 70]],
    [?assertEqual(#{}, yuzu_gw_retry_hint:trailers(Bad))
     || Bad <- [0, -1, 5.0, 5000.5, <<"5000">>, "5000", infinity]].

%% ^[0-9]+$ and at most 300000.
assert_wire_value(Value) ->
    ?assert(is_binary(Value)),
    ?assertEqual(match, re:run(Value, <<"^[0-9]+$">>, [{capture, none}, dollar_endonly])),
    ?assert(binary_to_integer(Value) =< 300000),
    ?assert(binary_to_integer(Value) >= 1).

delay_for_a_backlog() ->
    %% The default: 5 s for one bound's worth of starts.
    ?assertEqual(5000, yuzu_gw_retry_hint:backlog_delay_ms(4000, 4000)),
    ?assertEqual(7500, yuzu_gw_retry_hint:backlog_delay_ms(6000, 4000)),
    ?assertEqual(10000, yuzu_gw_retry_hint:backlog_delay_ms(8000, 4000)),
    ?assertEqual(25000, yuzu_gw_retry_hint:backlog_delay_ms(20000, 4000)),
    %% Never below the setting (a backlog read after starts finished), never
    %% above the agent daemon's longest delay, and no bound is no ratio.
    ?assertEqual(5000, yuzu_gw_retry_hint:backlog_delay_ms(10, 4000)),
    ?assertEqual(5000, yuzu_gw_retry_hint:backlog_delay_ms(0, 4000)),
    ?assertEqual(300000, yuzu_gw_retry_hint:backlog_delay_ms(1000000, 1)),
    ?assertEqual(5000, yuzu_gw_retry_hint:backlog_delay_ms(500, 0)),
    application:set_env(yuzu_gw, ?KEY, 2000),
    ?assertEqual(2000, yuzu_gw_retry_hint:backlog_delay_ms(100, 100)),
    ?assertEqual(3000, yuzu_gw_retry_hint:backlog_delay_ms(150, 100)).

setting() ->
    ?assertEqual(5000, yuzu_gw_retry_hint:base_ms()),
    application:set_env(yuzu_gw, ?KEY, 0),
    ?assertEqual(0, yuzu_gw_retry_hint:base_ms()),
    ?assertEqual(0, yuzu_gw_retry_hint:backlog_delay_ms(8000, 4000)),
    ?assertEqual(#{}, yuzu_gw_retry_hint:trailers(yuzu_gw_retry_hint:backlog_delay_ms(8000, 4000))),
    %% Every delay the mapping can produce is a non-negative integer of at most
    %% 300000, for any setting, backlog and bound.
    [begin
         application:set_env(yuzu_gw, ?KEY, Base),
         Ms = yuzu_gw_retry_hint:backlog_delay_ms(Backlog, Bound),
         ?assert(is_integer(Ms) andalso Ms >= 0 andalso Ms =< 300000)
     end || Base <- [0, 1, 5000, 300000, -3, 1 bsl 40, bad],
            Backlog <- [0, 1, 4000, 1000000, 1 bsl 62],
            Bound <- [0, 1, 4000, 1000000]],
    application:set_env(yuzu_gw, ?KEY, 300000),
    ?assertEqual(300000, yuzu_gw_retry_hint:base_ms()),
    [begin
         application:set_env(yuzu_gw, ?KEY, Bad),
         ?assertEqual(5000, yuzu_gw_retry_hint:base_ms()),
         ?assertEqual(ok, yuzu_gw_retry_hint:check_env())
     end || Bad <- [-1, 300001, 5.0, "5000", <<"5000">>, undefined]].
