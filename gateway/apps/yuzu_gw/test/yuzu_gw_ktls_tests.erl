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
%%%     is TLS 1.2 only, and the handshakes are counted;
%%%   - a rotated certificate and key are served after the listener's file
%%%     check, and a pair that does not build keeps the current context;
%%%   - PARITY: the same five clients (no certificate, the CA-issued agent
%%%     certificate, a self-signed one, an expired CA-issued one, and the
%%%     agent's certificate without its key) get the same outcome from an OTP
%%%     ssl listener and a kTLS listener, for the witnessing and the one-way
%%%     posture, and the outcome is the one the posture promises.
%%% Only one kTLS listener can run per node, so each posture has its own setup.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_ktls_tests).
-include_lib("eunit/include/eunit.hrl").
-include_lib("public_key/include/public_key.hrl").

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

%% A VM-wide delay_send default refuses the listener at the kernel probe (with
%% the NIF loaded; without it the probe refuses with ktls_nif_not_loaded first).
vm_delay_send_is_refused_test_() ->
    case yuzu_gw_ktls_nif:loaded() of
        true -> [fun vm_delay_send_is_refused/0];
        {false, Why} -> skipped("VM-wide delay_send", {nif, Why})
    end.

vm_delay_send_is_refused() ->
    case yuzu_gw_ktls_nif:loaded() of
        true ->
            Old = application:get_env(kernel, inet_default_listen_options),
            application:set_env(kernel, inet_default_listen_options, [{delay_send, true}]),
            try
                ?assertEqual({error, ktls_delay_send}, yuzu_gw_ktls:probe_kernel())
            after
                case Old of
                    {ok, V} -> application:set_env(kernel, inet_default_listen_options, V);
                    undefined -> application:unset_env(kernel, inet_default_listen_options)
                end
            end;
        {false, _} ->
            ok
    end.

%% Readiness (yuzu_gw_health:check_ktls/0): a `ktls => true' listener is ready
%% only while the NIF is loaded and a live listener owns the context.
ktls_readiness_test() ->
    Old = application:get_env(yuzu_gw, grpc_listeners),
    Undo = fun() -> case Old of
                        {ok, V} -> application:set_env(yuzu_gw, grpc_listeners, V);
                        undefined -> application:unset_env(yuzu_gw, grpc_listeners)
                    end end,
    try
        application:set_env(yuzu_gw, grpc_listeners, [#{name => plain, tls => #{}}]),
        ?assertEqual({<<"ktls">>, true}, yuzu_gw_health:check_ktls()),
        application:set_env(yuzu_gw, grpc_listeners, [#{name => k, tls => #{ktls => true}}]),
        undefined = yuzu_gw_ktls_transport:owner(),
        ?assertEqual({<<"ktls">>, false}, yuzu_gw_health:check_ktls()),
        Dead = spawn(fun() -> ok end),
        MRef = erlang:monitor(process, Dead),
        receive {'DOWN', MRef, process, Dead, _} -> ok end,
        ok = yuzu_gw_ktls_transport:set_ctx(Dead, make_ref()),
        try
            ?assertEqual({<<"ktls">>, false}, yuzu_gw_health:check_ktls())
        after
            ok = yuzu_gw_ktls_transport:clear_ctx(Dead)
        end,
        ok = yuzu_gw_ktls_transport:set_ctx(self(), make_ref()),
        try
            ?assertEqual({<<"ktls">>, yuzu_gw_ktls_nif:loaded() =:= true},
                         yuzu_gw_health:check_ktls()),
            %% the kernel re-probe (every reload tick) reporting no kernel TLS
            ok = yuzu_gw_ktls_transport:set_kernel_ok(false),
            try
                ?assertEqual({<<"ktls">>, false}, yuzu_gw_health:check_ktls())
            after
                ok = yuzu_gw_ktls_transport:set_kernel_ok(true)
            end,
            ?assertEqual({<<"ktls">>, yuzu_gw_ktls_nif:loaded() =:= true},
                         yuzu_gw_health:check_ktls())
        after
            ok = yuzu_gw_ktls_transport:clear_ctx(self())
        end
    after
        Undo()
    end.

files_token_test() ->
    Dir = filename:join(temp_base(), "yuzu_test_ktls_" ++ os:getpid() ++ "_" ++ integer_to_list(erlang:unique_integer([positive]))),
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
%%% Live: parity with the OTP ssl path, client by client
%%%-------------------------------------------------------------------

%% The same clients against an OTP ssl listener and a kTLS listener of the
%% same posture; what the handler sees (the witnessed leaf, byte for byte, and
%% the witnessing marker) or the refusal must be the same on both.
parity_test_() ->
    {setup,
     fun parity_setup/0,
     fun parity_cleanup/1,
     fun(#{} = S) ->
             [{"witnessing: " ++ Label ++ " gets the same outcome on ssl and kTLS",
               fun() -> parity(S, witness, Client) end}
              || {Label, Client} <- clients()]
             ++ [{"one-way: " ++ Label ++ " gets the same outcome on ssl and kTLS",
                  fun() -> parity(S, oneway, Client) end}
                 || {Label, Client} <- clients()];
        ({skip, Why}) ->
             skipped("parity", Why)
     end}.

clients() ->
    [{"no certificate", undefined},
     {"the agent's CA-issued certificate", "agent"},
     {"a self-signed certificate (bad: no chain to the CA)", "selfs"},
     {"an EXPIRED CA-issued certificate", "expired"},
     {"the agent's certificate without its key", wrong_key}].

parity_setup() ->
    case live_kernel() of
        ok ->
            case yuzu_gw_authz_tests:setup_certs() of
                {error, Why} ->
                    {skip, {certs, Why}};
                Certs = #{dir := Dir, ca := Ca} ->
                    {ok, _} = application:ensure_all_started(ssl),
                    ok = make_expired(Certs),
                    Base = #{certfile => filename:join(Dir, "gw.pem"),
                             keyfile => filename:join(Dir, "gw.key"), cacertfile => Ca},
                    Witness = Base#{verify => verify_peer, fail_if_no_peer_cert => false,
                                    witness_client_cert => true},
                    OneWay = Base#{verify => verify_none, fail_if_no_peer_cert => false},
                    Start = fun(Name, Tls) ->
                                yuzu_gw_test_listener:start(
                                  #{name => Name, service_protos => [agent_pb],
                                    services => #{?SVC => ?MODULE}, tls => Tls})
                            end,
                    %% one kTLS listener per node: the one-way pair runs after the
                    %% witnessing pair, on a listener started then (parity/3)
                    {SslW, SslWPid} = Start(parity_ssl_witness, Witness),
                    {SslO, SslOPid} = Start(parity_ssl_oneway, OneWay),
                    #{certs => Certs, start => Start, ktls_tls => #{witness => Witness#{ktls => true},
                                                                  oneway => OneWay#{ktls => true}},
                      ssl_ports => #{witness => SslW, oneway => SslO},
                      listeners => [SslWPid, SslOPid]}
            end;
        {skip, _} = Skip ->
            Skip
    end.

parity_cleanup({skip, _}) ->
    ok;
parity_cleanup(#{certs := Certs, listeners := Pids}) ->
    [ok = yuzu_gw_test_listener:stop(P) || P <- Pids],
    yuzu_gw_authz_tests:cleanup_certs(Certs).

parity(#{start := Start, ktls_tls := KTls, ssl_ports := SslPorts} = S, Posture, Client) ->
    {KPort, KPid} = Start(list_to_atom("parity_ktls_" ++ atom_to_list(Posture)),
                          maps:get(Posture, KTls)),
    try
        Ssl = outcome(S#{port => maps:get(Posture, SslPorts)}, Client),
        Ktls = outcome(S#{port => KPort}, Client),
        ?assertEqual(Ssl, Ktls),
        %% and the outcome is the one the posture promises
        ?assertEqual(expected(S, Posture, Client), Ktls)
    after
        ok = yuzu_gw_test_listener:stop(KPid)
    end.

outcome(#{certs := #{dir := Dir}} = S, wrong_key) ->
    case raw_connect(S, [{certfile, filename:join(Dir, "agent.pem")},
                         {keyfile, filename:join(Dir, "selfs.key")}]) of
        {ok, connected} -> served;
        {error, _} -> refused
    end;
outcome(S, Leaf) ->
    cert_of(S, Leaf).

%% wrong_key is `refused' in BOTH postures: the OTP client itself will not use a
%% certificate with a key that does not match it, so on the one-way listener
%% (which asks for no certificate) the refusal is the client's. The row proves
%% the two paths agree; it does not on its own prove the SERVER checks
%% CertificateVerify (OpenSSL always does; the fuzz harness drives it with
%% mutated client records). The same holds for the ssl path's CH-3 test in
%% yuzu_grpc_client_tls_tests.
expected(_S, _Posture, wrong_key) -> refused;
expected(_S, witness, undefined) -> {none, true};
expected(S, witness, Leaf) -> {der(S, Leaf), true};
expected(_S, oneway, _Leaf) -> {none, false}.

%% expired.pem: agent.pem re-signed by the test CA with a validity that ended in
%% 2020, and agent.key as its key.
make_expired(#{dir := Dir}) ->
    {ok, CaKeyPem} = file:read_file(filename:join(Dir, "ca.key")),
    [CaKey] = [public_key:pem_entry_decode(E) || {'ECPrivateKey', _, _} = E
                                                   <- public_key:pem_decode(CaKeyPem)],
    {ok, AgentPem} = file:read_file(filename:join(Dir, "agent.pem")),
    [{'Certificate', AgentDer, not_encrypted} | _] = public_key:pem_decode(AgentPem),
    #'OTPCertificate'{tbsCertificate = Tbs} = public_key:pkix_decode_cert(AgentDer, otp),
    Expired = Tbs#'OTPTBSCertificate'{
                serialNumber = Tbs#'OTPTBSCertificate'.serialNumber + 1,
                validity = #'Validity'{notBefore = {utcTime, "200101000000Z"},
                                       notAfter = {utcTime, "200102000000Z"}}},
    Der = public_key:pkix_sign(Expired, CaKey),
    ok = file:write_file(filename:join(Dir, "expired.pem"),
                         public_key:pem_encode([{'Certificate', Der, not_encrypted}])),
    {ok, _} = file:copy(filename:join(Dir, "agent.key"), filename:join(Dir, "expired.key")),
    ok.

%%%-------------------------------------------------------------------
%%% Live: the context follows its certificate files
%%%-------------------------------------------------------------------

reload_test_() ->
    {setup,
     fun reload_setup/0,
     fun cleanup/1,
     fun(#{} = S) ->
             [{"a rotated certificate and key are served by new handshakes after the check; "
               "a file that does not build keeps the current context",
               fun() -> reload(S) end}];
        ({skip, Why}) ->
             skipped("reload", Why)
     end}.

reload_setup() ->
    case live_kernel() of
        ok ->
            case yuzu_gw_authz_tests:setup_certs() of
                {error, Why} ->
                    {skip, {certs, Why}};
                Certs = #{dir := Dir, ca := Ca} ->
                    {ok, _} = application:ensure_all_started(ssl),
                    [{ok, _} = file:copy(filename:join(Dir, "gw" ++ Ext), filename:join(Dir, "live" ++ Ext))
                     || Ext <- [".pem", ".key"]],
                    Tls = #{certfile => filename:join(Dir, "live.pem"),
                            keyfile => filename:join(Dir, "live.key"),
                            cacertfile => Ca, ktls => true, verify => verify_none},
                    {Port, Pid} = yuzu_gw_test_listener:start(
                                    #{name => ktls_reload, service_protos => [agent_pb],
                                      services => #{?SVC => ?MODULE}, tls => Tls}),
                    #{certs => Certs, port => Port, listener => Pid, relay => undefined}
            end;
        {skip, _} = Skip ->
            Skip
    end.

reload(#{certs := #{dir := Dir}, listener := Pid} = S) ->
    Recheck = fun() -> Pid ! ktls_reload, _ = sys:get_state(Pid), ok end,
    ?assertEqual(der(S, "gw"), server_cert(S)),
    [{ok, _} = file:copy(filename:join(Dir, "srv" ++ Ext), filename:join(Dir, "live" ++ Ext))
     || Ext <- [".pem", ".key"]],
    ok = Recheck(),
    ?assertEqual(der(S, "srv"), server_cert(S)),
    %% a key that does not match the certificate: the context does not build
    {ok, _} = file:copy(filename:join(Dir, "gw.key"), filename:join(Dir, "live.key")),
    ok = Recheck(),
    ?assertEqual(der(S, "srv"), server_cert(S)).

%% The SHA-256 (hex) of the leaf a fresh handshake is served.
server_cert(#{port := Port, certs := #{ca := Ca}}) ->
    {ok, Sock} = ssl:connect("127.0.0.1", Port,
                             [{cacertfile, Ca}, {verify, verify_peer}, {versions, ['tlsv1.2']},
                              {server_name_indication, "localhost"},
                              {alpn_advertised_protocols, [<<"h2">>]}], 5000),
    {ok, Der} = ssl:peercert(Sock),
    ok = ssl:close(Sock),
    binary:encode_hex(crypto:hash(sha256, Der)).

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
