%%%-------------------------------------------------------------------
%%% @doc yuzu_gw_eunit_prelude never asserts, so a change that broke it would
%%% go unnoticed: the shards would just lose their warm-up (#10979). These
%%% tests call its run/1 directly and assert that it does what it is for.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_eunit_prelude_tests).
-include_lib("eunit/include/eunit.hrl").

%% Every application's modules load, a module of each is loaded afterwards,
%% and the TLS handshake exchanged its bytes. The timeouts sit above the
%% prelude's own deadline (tests/test_gateway_eunit_shards.py), so warm_up/0,
%% which stops itself at that deadline, is never cancelled by EUnit. run/1 has
%% no overall deadline (only its handshake steps are bounded). In a shard it
%% usually runs after the prelude has loaded the code and is quick; in the
%% whole-suite run, or after a prelude cut short, it may be the first to load
%% it, which the 180 s timeout covers.
run_loads_every_app_and_completes_the_handshake_test_() ->
    {timeout, 180,
     fun() ->
         #{loaded := Loaded, handshake := Handshake} = yuzu_gw_eunit_prelude:run(none),
         ?assertEqual([gun, cowboy, cowlib, ranch, ssl, public_key, crypto, yuzu_gw],
                      [App || {App, _} <- Loaded]),
         [?assertEqual({App, ok}, {App, Result}) || {App, Result} <- Loaded],
         [?assertNotEqual({M, false}, {M, code:is_loaded(M)})
          || M <- [gun_http2, cowboy_http2, cow_http2, ranch_acceptor, ssl_handshake,
                   pubkey_cert, crypto, yuzu_grpc_client]],
         ?assertEqual({exchanged, <<"q">>}, Handshake)
     end}.

%% warm_up/0 returns ok whatever happens inside it: it is the first test of
%% every shard and must not fail one.
warm_up_returns_ok_test_() ->
    {timeout, 180, fun() -> ?assertEqual(ok, yuzu_gw_eunit_prelude:warm_up()) end}.
