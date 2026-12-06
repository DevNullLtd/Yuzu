%%%-------------------------------------------------------------------
%%% @doc The kTLS agent listener (`tls => #{ktls => true}': yuzu_gw_ktls,
%%% yuzu_gw_ktls_nif, yuzu_gw_ktls_transport) over real sockets.
%%%
%%% Always:
%%%   - a built NIF loads (a .so in priv/ that does not load is a failure);
%%%   - without the NIF a kTLS listener refuses to start and nothing falls
%%%     back to OTP ssl.
%%% With the NIF loaded and a kernel that takes TCP_ULP "tls" (Linux with the
%%% `tls' module), or when YUZU_REQUIRE_KTLS_TESTS=1 makes their absence a
%%% failure, against the gun-based production client:
%%%   - a witnessing kTLS listener behaves as the OTP ssl witness listener does
%%%     (yuzu_grpc_client_tls_tests): a certless client is served and seen as
%%%     certless, the agent's own certificate and a certificate the gateway
%%%     cannot chain are both witnessed BYTE FOR BYTE, a presented certificate
%%%     whose key the client does not hold fails the handshake, and the
%%%     handler is told the listener witnesses;
%%%   - a one-way kTLS listener requests no certificate, so a client that has
%%%     one is seen as certless and the listener does not claim to witness;
%%%   - behind a PROXY-protocol relay the header's address is the origin and
%%%     the client certificate still reaches the handler (TLS end to end);
%%%   - ALPN settles on h2 (an http/1.1-only client is refused), the listener
%%%     is TLS 1.2 only, and the handshakes are counted.
%%% Only one kTLS listener can run per node, so each posture has its own setup.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_ktls_tests).
-include_lib("eunit/include/eunit.hrl").

%% the service of the listeners here
-export([heartbeat/2]).

-define(SVC, 'yuzu.agent.v1.AgentService').
-define(HEARTBEAT, <<"/yuzu.agent.v1.AgentService/Heartbeat">>).
-define(CLIENT, {203, 0, 113, 9}).

%%%-------------------------------------------------------------------
%%% Without a live kernel
%%%-------------------------------------------------------------------

built_nif_loads_test() ->
    So = filename:join(priv_dir(), "yuzu_gw_ktls_nif.so"),
    case filelib:is_regular(So) of
        true -> ?assertEqual(true, yuzu_gw_ktls_nif:loaded());
        false -> ok
    end.

without_nif_nothing_falls_back_test() ->
    case yuzu_gw_ktls_nif:loaded() of
        true ->
            ok;
        {false, _} ->
            ?assertEqual({error, ktls_nif_not_loaded}, yuzu_gw_ktls:probe_kernel()),
            ?assertMatch({error, {ktls_nif_not_loaded, _}},
                         yuzu_gw_ktls:new_ctx(#{certfile => "x.pem", keyfile => "x.key",
                                                ciphers => yuzu_gw_ktls:ktls_ciphers()})),
            ?assertMatch({error, {listen_failed, {ktls_nif_not_loaded, _}}},
                         yuzu_grpc_listener:start(
                           #{name => ktls_no_nif, service_protos => [agent_pb],
                             services => #{?SVC => ?MODULE},
                             listen => #{port => 0, ip => {127, 0, 0, 1}},
                             tls => #{certfile => "x.pem", keyfile => "x.key",
                                      cacertfile => "ca.pem", ktls => true,
                                      verify => verify_none}})),
            %% and the failed start left no context behind for the next listener
            ?assertEqual(undefined, yuzu_gw_ktls_transport:owner())
    end.

files_token_test() ->
    Dir = filename:join(temp_base(), "yuzu_test_ktls_" ++ integer_to_list(erlang:unique_integer([positive]))),
    ok = filelib:ensure_dir(filename:join(Dir, "x")),
    try
        [C, K, Ca] = [filename:join(Dir, F) || F <- ["c.pem", "k.pem", "ca.pem"]],
        [ok = file:write_file(F, F) || F <- [C, K, Ca]],
        Tls = #{certfile => C, keyfile => K, cacertfile => Ca},
        T1 = yuzu_gw_ktls:files_token(Tls),
        ?assert(is_binary(T1)),
        %% the CA file counts only when witnessing (only then is it read)
        ok = file:write_file(Ca, <<"other">>),
        ?assertEqual(T1, yuzu_gw_ktls:files_token(Tls)),
        ?assertNotEqual(T1, yuzu_gw_ktls:files_token(Tls#{witness_client_cert => true})),
        ok = file:write_file(K, <<"rotated">>),
        ?assertNotEqual(T1, yuzu_gw_ktls:files_token(Tls)),
        ok = file:delete(C),
        ?assertEqual(unreadable, yuzu_gw_ktls:files_token(Tls))
    after
        _ = file:del_dir_r(Dir)
    end.

%%%-------------------------------------------------------------------
%%% Live: a witnessing kTLS listener
%%%-------------------------------------------------------------------

witness_test_() ->
    live("witness", #{verify => verify_peer, fail_if_no_peer_cert => false,
                      witness_client_cert => true}, #{},
         fun(S) ->
             [{"a certless client is served; the handler sees no certificate and a witnessing listener",
               fun() -> ?assertEqual({none, true}, cert_of(S, undefined)) end},
              {"the agent's certificate is witnessed byte for byte",
               fun() -> ?assertEqual({der(S, "agent"), true}, cert_of(S, "agent")) end},
              {"a certificate the gateway cannot chain is witnessed, not refused",
               fun() -> ?assertEqual({der(S, "selfs"), true}, cert_of(S, "selfs")) end},
              {"a presented certificate whose key the client does not hold fails the handshake",
               {timeout, 30, fun() -> no_key_possession(S) end}},
              {"ALPN settles on h2: an http/1.1-only client is refused at the handshake",
               fun() -> ?assertMatch({error, _}, raw_connect(S, [{alpn_advertised_protocols, [<<"http/1.1">>]}])) end},
              {"TLS 1.2 only: a TLS 1.3-only client is refused",
               fun() -> ?assertMatch({error, _}, raw_connect(S, [{versions, ['tlsv1.3']}])) end},
              {"many calls on one connection, and the handshakes are counted",
               fun() -> many_calls(S) end}]
         end).

oneway_test_() ->
    live("one-way", #{verify => verify_none, fail_if_no_peer_cert => false}, #{},
         fun(S) ->
             [{"no certificate is requested: a client that has one is seen as certless, "
               "and the listener does not claim to witness",
               fun() -> ?assertEqual({none, false}, cert_of(S, "agent")) end}]
         end).

proxied_test_() ->
    live("proxied witness", #{verify => verify_peer, fail_if_no_peer_cert => false,
                              witness_client_cert => true},
         #{origin => #{mode => proxy_protocol, sources => [{127, 0, 0, 1}]}},
         fun(S) ->
             [{"PROXY protocol before kTLS: the header's address is the origin and the "
               "certificate still reaches the handler",
               fun() ->
                   ?assertEqual({der(S, "agent"), true, <<"203.0.113.9">>, <<"proxy_protocol">>},
                                cert_origin_of(S, "agent"))
               end},
              {"...and a certless client behind the proxy is served",
               fun() ->
                   ?assertEqual({none, true, <<"203.0.113.9">>, <<"proxy_protocol">>},
                                cert_origin_of(S, undefined))
               end}]
         end).

%%%-------------------------------------------------------------------
%%% Fixture
%%%-------------------------------------------------------------------

live(Label, TlsExtra, EntryExtra, Tests) ->
    {setup,
     fun() -> setup(TlsExtra, EntryExtra) end,
     fun cleanup/1,
     fun(#{} = S) -> Tests(S);
        ({skip, Why}) -> skipped(Label, Why)
     end}.

setup(TlsExtra, EntryExtra) ->
    case live_kernel() of
        ok ->
            case yuzu_gw_authz_tests:setup_certs() of
                {error, Why} ->
                    {skip, {certs, Why}};
                Certs = #{dir := Dir, ca := Ca} ->
                    {ok, _} = application:ensure_all_started(ssl),
                    Tls = maps:merge(#{certfile => filename:join(Dir, "gw.pem"),
                                       keyfile => filename:join(Dir, "gw.key"),
                                       cacertfile => Ca, ktls => true}, TlsExtra),
                    {Port, Pid} = yuzu_gw_test_listener:start(
                                    maps:merge(#{name => ktls_live, service_protos => [agent_pb],
                                                 services => #{?SVC => ?MODULE}, tls => Tls},
                                               EntryExtra)),
                    Relay = case EntryExtra of
                                #{origin := #{mode := proxy_protocol}} ->
                                    yuzu_gw_test_relay:start(
                                      Port, yuzu_gw_test_relay:proxy_header(2, ?CLIENT));
                                _ ->
                                    undefined
                            end,
                    ConnectPort = case Relay of
                                      {RelayPort, _} -> RelayPort;
                                      undefined -> Port
                                  end,
                    #{certs => Certs, port => ConnectPort, listener => Pid, relay => Relay}
            end;
        {skip, _} = Skip ->
            Skip
    end.

cleanup({skip, _}) ->
    ok;
cleanup(#{certs := Certs, listener := Pid, relay := Relay}) ->
    case Relay of
        {_, R} -> yuzu_gw_test_relay:stop(R);
        undefined -> ok
    end,
    ok = yuzu_gw_test_listener:stop(Pid),
    yuzu_gw_authz_tests:cleanup_certs(Certs).

live_kernel() ->
    case yuzu_gw_ktls_nif:loaded() of
        true ->
            case yuzu_gw_ktls:probe_kernel() of
                ok -> ok;
                {error, Why} -> {skip, {kernel, Why}}
            end;
        {false, Why} ->
            {skip, {nif, Why}}
    end.

skipped(Label, Why) ->
    Reason = lists:flatten(io_lib:format("~0p", [Why])),
    case os:getenv("YUZU_REQUIRE_KTLS_TESTS") of
        "1" ->
            [{"kTLS " ++ Label ++ ": required (YUZU_REQUIRE_KTLS_TESTS=1) but unavailable: " ++ Reason,
              fun() -> erlang:error({ktls_unavailable, Why}) end}];
        _ ->
            io:format(user, "yuzu_gw_ktls_tests: ~s skipped (~s)~n", [Label, Reason]),
            []
    end.

%%%-------------------------------------------------------------------
%%% The service: what the handler sees
%%%-------------------------------------------------------------------

%% command_id: the SHA-256 (hex) of the client certificate the call carries, or
%% "none"; plugin: whether the listener witnesses; action: the origin and how
%% it was learned.
heartbeat(Ctx, _Request) ->
    Cert = case yuzu_grpc:peer_cert(Ctx) of
               undefined -> <<"none">>;
               Der -> binary:encode_hex(crypto:hash(sha256, Der))
           end,
    {Origin, Source} = case yuzu_grpc:origin(Ctx) of
                           {Ip, How} -> {yuzu_grpc_origin:format(Ip), atom_to_binary(How)};
                           undefined -> {<<"none">>, <<"none">>}
                       end,
    {ok, #{acknowledged => true,
           pending_commands => [#{command_id => Cert,
                                  plugin => atom_to_binary(yuzu_grpc:witnessing(Ctx)),
                                  action => Origin,
                                  parameters => #{<<"source">> => Source}}]}}.

%%%-------------------------------------------------------------------
%%% Helpers
%%%-------------------------------------------------------------------

cert_of(S, Leaf) ->
    {Cert, Witness, _, _} = cert_origin_of(S, Leaf),
    {Cert, Witness}.

cert_origin_of(#{port := Port, certs := Certs}, Leaf) ->
    Name = list_to_atom("yuzu_ktls_chan_" ++ integer_to_list(erlang:unique_integer([positive]))),
    Chan = yuzu_grpc_wire_tests:client_chan(Name, Port, Certs, Leaf),
    try
        {ok, #{pending_commands := [#{command_id := Cert, plugin := Witness, action := Origin,
                                      parameters := #{<<"source">> := Source}}]}, _} =
            yuzu_gw_test_client:unary(ctx:new(), ?HEARTBEAT, #{session_id => <<"k">>},
                                      heartbeat_def(), #{channel => Chan}),
        {case Cert of <<"none">> -> none; _ -> Cert end,
         binary_to_atom(Witness), Origin, Source}
    after
        yuzu_gw_test_listener:stop_channel(Chan)
    end.

many_calls(#{port := Port, certs := Certs} = S) ->
    Before = maps:get(ok, yuzu_gw_ktls:stats(), 0),
    Name = yuzu_ktls_many,
    Chan = yuzu_grpc_wire_tests:client_chan(Name, Port, Certs, "agent"),
    try
        [?assertMatch({ok, #{acknowledged := true}, _},
                      yuzu_gw_test_client:unary(ctx:new(), ?HEARTBEAT, #{session_id => <<"k">>},
                                                heartbeat_def(), #{channel => Chan}))
         || _ <- lists:seq(1, 50)]
    after
        yuzu_gw_test_listener:stop_channel(Chan)
    end,
    _ = S,
    ?assert(maps:get(ok, yuzu_gw_ktls:stats(), 0) > Before).

%% CH-3 on the kTLS path: the accept-any verify callback relaxes CHAIN
%% validation only; OpenSSL still checks CertificateVerify against the
%% presented leaf. The agent's leaf with the self-signed cert's key must not
%% complete a handshake.
no_key_possession(#{certs := #{dir := Dir}} = S) ->
    Result = raw_connect(S, [{certfile, filename:join(Dir, "agent.pem")},
                             {keyfile, filename:join(Dir, "selfs.key")}]),
    ?assertMatch({error, _}, Result).

%% A raw ssl handshake (and one read, which a server that tears a completed
%% handshake down fails): {ok, connected} or {error, _}.
raw_connect(#{port := Port, certs := #{ca := Ca}}, Extra) ->
    Opts0 = [{cacertfile, Ca}, {verify, verify_peer}, {versions, ['tlsv1.2']},
             {server_name_indication, "localhost"},
             {alpn_advertised_protocols, [<<"h2">>]}],
    Opts = lists:foldl(fun({K, _} = O, Acc) -> lists:keystore(K, 1, Acc, O) end, Opts0, Extra),
    try ssl:connect("127.0.0.1", Port, Opts, 5000) of
        {ok, Sock} ->
            %% HTTP/2 preface; the server answers with its SETTINGS
            ok = ssl:send(Sock, <<"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 0:24, 4, 0, 0:32>>),
            R = ssl:recv(Sock, 0, 2000),
            catch ssl:close(Sock),
            case R of
                {ok, _} -> {ok, connected};
                {error, _} = E -> E
            end;
        {error, _} = E ->
            E
    catch C:E ->
        {error, {C, E}}
    end.

der(#{certs := #{dir := Dir}}, Leaf) ->
    {ok, Pem} = file:read_file(filename:join(Dir, Leaf ++ ".pem")),
    [{'Certificate', Der, not_encrypted} | _] = public_key:pem_decode(Pem),
    binary:encode_hex(crypto:hash(sha256, Der)).

heartbeat_def() ->
    #{marshal => fun(M) -> agent_pb:encode_msg(M, 'yuzu.agent.v1.HeartbeatRequest') end,
      unmarshal => fun(B) -> agent_pb:decode_msg(B, 'yuzu.agent.v1.HeartbeatResponse') end}.

priv_dir() ->
    case code:priv_dir(yuzu_gw) of
        {error, bad_name} ->
            filename:join(filename:dirname(filename:dirname(code:which(yuzu_gw_ktls_nif))), "priv");
        Dir ->
            Dir
    end.

temp_base() ->
    case [V || N <- ["TMPDIR", "TEMP", "TMP"], V <- [os:getenv(N)], V =/= false, V =/= ""] of
        [Base | _] -> Base;
        [] -> "/tmp"
    end.
