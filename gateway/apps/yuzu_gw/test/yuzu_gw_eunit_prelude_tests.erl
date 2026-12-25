%%%-------------------------------------------------------------------
%%% @doc yuzu_gw_eunit_prelude never asserts, so a change that broke it would
%%% go unnoticed: the shards would just lose their warm-up (#10979). These
%%% tests call its run/1 directly and assert that it does what it is for.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_eunit_prelude_tests).
-include_lib("eunit/include/eunit.hrl").

%% Every application's modules load, and the TLS handshake completes.
run_loads_every_app_and_completes_the_handshake_test_() ->
    {timeout, 120,
     fun() ->
         #{loaded := Loaded, handshake := Handshake} = yuzu_gw_eunit_prelude:run(none),
         ?assertEqual([gun, cowboy, cowlib, ranch, ssl, public_key, crypto, yuzu_gw],
                      [App || {App, _} <- Loaded]),
         [?assertEqual({App, ok}, {App, Result}) || {App, Result} <- Loaded],
         ?assertEqual(ok, Handshake)
     end}.

%% warm_up/0 returns ok whatever happens inside it: it is the first test of
%% every shard and must not fail one.
warm_up_returns_ok_test_() ->
    {timeout, 120, fun() -> ?assertEqual(ok, yuzu_gw_eunit_prelude:warm_up()) end}.
