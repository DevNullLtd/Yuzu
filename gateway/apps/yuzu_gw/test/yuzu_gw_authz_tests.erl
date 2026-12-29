%%%-------------------------------------------------------------------
%%% @doc Tests for yuzu_gw_authz — the mgmt-plane SPKI peer pin (#1422).
%%%
%%% Mints a throwaway CA + leaves with openssl (same pattern and tool
%%% dependency as yuzu_gw_mtls_tests) shaped like the real
%%% default_certs.cpp / sign_agent_csr output:
%%%   srv      CN="Yuzu Default server",  EKU serverAuth,clientAuth
%%%   gw       CN="Yuzu Default gateway", EKU serverAuth,clientAuth (own key)
%%%   agent    CN=agent-123,              EKU clientAuth, agent URI SAN
%%%   collide  CN="Yuzu Default server",  EKU clientAuth  — the enrollment
%%%            CN-collision bypass an earlier CN-allowlist design admitted;
%%%            this MUST stay rejected (regression pin for the #1422 fix)
%%%   selfs    self-signed, CN="Yuzu Default server", EKU serverAuth
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_authz_tests).
-include_lib("eunit/include/eunit.hrl").

%% cert-mint helpers shared with yuzu_gw_authz_rpc_tests and the
%% connection-binding transport tests; temp_base/0 is also used by
%% yuzu_gw_app_tests
-export([setup_certs/0, setup_certs/1, cleanup_certs/1, der/2,
         certs_unavailable/2, openssl/1, temp_base/0]).

%%%-------------------------------------------------------------------
%%% Fixture
%%%-------------------------------------------------------------------

authz_test_() ->
    {setup,
     fun setup_published/0,
     fun cleanup_certs/1,
     fun(Certs) ->
        case Certs of
            #{} ->
                [{"srv leaf accepted via cert_file pin",
                  fun() -> accept_cert_file_pin(Certs) end},
                 {"srv leaf accepted via spki_sha256 hex pin",
                  fun() -> accept_hex_pin(Certs) end},
                 {"spki hash matches openssl's own SPKI digest",
                  fun() -> spki_matches_openssl(Certs) end},
                 {"agent leaf rejected (no serverAuth EKU, wrong key)",
                  fun() -> reject_agent_leaf(Certs) end},
                 {"REGRESSION: agent leaf with CN='Yuzu Default server' rejected",
                  fun() -> reject_cn_collision(Certs) end},
                 {"gateway leaf rejected (serverAuth EKU but wrong key)",
                  fun() -> reject_gateway_leaf(Certs) end},
                 {"self-signed cert with pinned-looking subject rejected",
                  fun() -> reject_self_signed(Certs) end},
                 {"empty pin list rejects (fail closed)",
                  fun() -> reject_empty_pins(Certs) end},
                 {"garbage DER rejected",
                  fun() -> reject_garbage_der() end},
                 {"malformed pins are skipped; all-malformed rejects",
                  fun() -> malformed_pins(Certs) end},
                 {"two-pin rotation overlap: both keys accepted",
                  fun() -> rotation_overlap(Certs) end},
                 {"cert_file pin re-reads after the file changes",
                  fun() -> file_pin_rotation(Certs) end},
                 {"check_mgmt_peer reads pins from app env",
                  fun() -> app_env_entry_point(Certs) end}];
            {error, Why} ->
                %% openssl unavailable / mint failed: no tests, announced, or
                %% a failing test when YUZU_REQUIRE_TLS_TESTS=1.
                certs_unavailable("yuzu_gw_authz_tests", Why)
        end
     end}.

certificate_paths_test_() ->
    case os:find_executable("openssl") of
        false -> certs_unavailable("certificate path fixture", openssl_missing);
        _ -> certificate_paths_case()
    end.

certificate_paths_case() ->
    {timeout, 30, fun() ->
        Salt = binary_to_list(binary:encode_hex(crypto:strong_rand_bytes(8))),
        Base = filename:join(temp_base(),
                             "yuzu_test_cert_paths_" ++ Salt ++ " with ' quote"),
        try
            Certs = setup_certs(Base),
            try
                ?assertMatch(#{srv_pem := _}, Certs),
                ?assert(byte_size(der(Certs, srv_pem)) > 0),
                spki_matches_openssl(Certs)
            after cleanup_certs(Certs)
            end,
            ?assertNot(filelib:is_dir(maps:get(dir, Certs)))
        after
            _ = file:del_dir_r(Base)
        end
    end}.

openssl_exit_status_test_() ->
    case os:find_executable("openssl") of
        false -> certs_unavailable("OpenSSL exit status fixture", openssl_missing);
        _ -> fun() ->
            Args = ["req", "-yuzu-test-invalid-option"],
            {error, {openssl_failed, Status, Args, Output}} = openssl(Args),
            ?assert(Status =/= 0),
            ?assert(byte_size(Output) > 0)
        end
    end.

missing_openssl_cleans_fixture_test() ->
    SavedPath = os:getenv("PATH"),
    Salt = binary_to_list(binary:encode_hex(crypto:strong_rand_bytes(8))),
    Base = filename:join(temp_base(), "yuzu_test_missing_openssl_" ++ Salt),
    try
        true = os:putenv("PATH", ""),
        ?assertEqual({error, openssl_missing}, setup_certs(Base)),
        ?assertEqual({ok, []}, file:list_dir(Base))
    after
        case SavedPath of false -> os:unsetenv("PATH"); _ -> os:putenv("PATH", SavedPath) end,
        _ = file:del_dir_r(Base)
    end.

%%%-------------------------------------------------------------------
%%% Cases
%%%-------------------------------------------------------------------

accept_cert_file_pin(#{srv_pem := SrvPem} = Certs) ->
    ?assertEqual({true, <<"yuzu-server">>},
                 yuzu_gw_authz:check_peer(der(Certs, srv_pem),
                                          [{cert_file, SrvPem}])).

accept_hex_pin(Certs) ->
    Der = der(Certs, srv_pem),
    {ok, Spki} = yuzu_gw_authz:spki_sha256(Der),
    Hex = binary_to_list(binary:encode_hex(Spki)),
    ?assertEqual({true, <<"yuzu-server">>},
                 yuzu_gw_authz:check_peer(Der, [{spki_sha256, Hex}])),
    %% lowercase hex must work too (operators will paste openssl output)
    ?assertEqual({true, <<"yuzu-server">>},
                 yuzu_gw_authz:check_peer(Der, [{spki_sha256, string:lowercase(Hex)}])).

%% Empirically validates the plain-decode → der_encode SPKI round trip
%% against openssl's own extraction of the same certificate's public key.
spki_matches_openssl(#{srv_pem := SrvPem, dir := Dir} = Certs) ->
    {ok, Spki} = yuzu_gw_authz:spki_sha256(der(Certs, srv_pem)),
    Pub = filename:join(Dir, "spki-public.pem"),
    SpkiFile = filename:join(Dir, "spki-public.der"),
    {ok, _} = openssl(["x509", "-in", SrvPem, "-pubkey", "-noout", "-out", Pub]),
    {ok, _} = openssl(["pkey", "-pubin", "-in", Pub, "-outform", "DER", "-out", SpkiFile]),
    {ok, Output} = openssl(["dgst", "-sha256", "-hex", SpkiFile]),
    Out = binary_to_list(Output),
    %% output shape: "SHA2-256(stdin)= <hex>\n" (tool-version dependent
    %% prefix) — take the last whitespace-separated token.
    OpensslHex = lists:last(string:lexemes(string:trim(Out), " =\n")),
    ?assertEqual(string:lowercase(binary_to_list(binary:encode_hex(Spki))),
                 string:lowercase(OpensslHex)).

reject_agent_leaf(#{srv_pem := SrvPem} = Certs) ->
    ?assertEqual(false,
                 yuzu_gw_authz:check_peer(der(Certs, agent_pem),
                                          [{cert_file, SrvPem}])),
    %% and specifically: no serverAuth EKU
    ?assertNot(yuzu_gw_authz:has_server_auth_eku(der(Certs, agent_pem))).

reject_cn_collision(#{srv_pem := SrvPem} = Certs) ->
    %% The bypass a CN allowlist admits: a CA-issued AGENT leaf whose CN
    %% is exactly the server's ("--agent-id 'Yuzu Default server'"). The
    %% SPKI pin must reject it — the attacker never holds the server key.
    ?assertEqual(false,
                 yuzu_gw_authz:check_peer(der(Certs, collide_pem),
                                          [{cert_file, SrvPem}])).

reject_gateway_leaf(#{srv_pem := SrvPem} = Certs) ->
    %% default-gateway carries serverAuth+clientAuth AND its key is
    %% group-readable in the shared cert volume — EKU alone must not admit
    %% it; the key pin must.
    Der = der(Certs, gw_pem),
    ?assert(yuzu_gw_authz:has_server_auth_eku(Der)),
    ?assertEqual(false,
                 yuzu_gw_authz:check_peer(Der, [{cert_file, SrvPem}])).

reject_self_signed(#{srv_pem := SrvPem} = Certs) ->
    ?assertEqual(false,
                 yuzu_gw_authz:check_peer(der(Certs, selfs_pem),
                                          [{cert_file, SrvPem}])).

reject_empty_pins(Certs) ->
    ?assertEqual(false, yuzu_gw_authz:check_peer(der(Certs, srv_pem), [])).

reject_garbage_der() ->
    ?assertEqual(false, yuzu_gw_authz:check_peer(<<1, 2, 3, 4>>,
                                                 [{spki_sha256, lists:duplicate(64, $a)}])),
    ?assertEqual(false, yuzu_gw_authz:check_peer(not_a_binary,
                                                 [{spki_sha256, lists:duplicate(64, $a)}])).

malformed_pins(#{srv_pem := SrvPem} = Certs) ->
    Der = der(Certs, srv_pem),
    %% all malformed / unreadable → fail closed
    ?assertEqual(false,
                 yuzu_gw_authz:check_peer(Der,
                     [{spki_sha256, "zz"}, {cert_file, "/nonexistent/x.pem"}, bogus])),
    %% one malformed + one good → good pin still admits
    ?assertEqual({true, <<"yuzu-server">>},
                 yuzu_gw_authz:check_peer(Der,
                     [{spki_sha256, "zz"}, {cert_file, SrvPem}])).

rotation_overlap(#{srv_pem := SrvPem} = Certs) ->
    %% Overlap window: old pin (hex of gw key, standing in for the outgoing
    %% leaf) + new pin (srv cert file) — a peer matching EITHER is admitted.
    {ok, GwSpki} = yuzu_gw_authz:spki_sha256(der(Certs, gw_pem)),
    Pins = [{spki_sha256, binary_to_list(binary:encode_hex(GwSpki))},
            {cert_file, SrvPem}],
    ?assertEqual({true, <<"yuzu-server">>},
                 yuzu_gw_authz:check_peer(der(Certs, srv_pem), Pins)),
    ?assertEqual({true, <<"yuzu-server">>},
                 yuzu_gw_authz:check_peer(der(Certs, gw_pem), Pins)).

file_pin_rotation(#{dir := Dir, srv_pem := SrvPem, gw_pem := GwPem} = Certs) ->
    %% Pin path starts as a copy of srv; after the file is replaced (new
    %% mtime), the pin must follow the NEW cert without a process restart --
    %% from the watcher's next refresh (yuzu_gw_mgmt_pins), which is what makes
    %% it visible to the check: until then the OLD key is still the pin.
    Rotating = filename:join(Dir, "rotating.pem"),
    {ok, _} = file:copy(SrvPem, Rotating),
    ok = file:change_time(Rotating, {{2020, 1, 1}, {0, 0, 0}}),
    Pins = [{cert_file, Rotating}],
    ok = yuzu_gw_mgmt_pins:refresh(Pins),
    ?assertEqual({true, <<"yuzu-server">>},
                 yuzu_gw_authz:check_peer(der(Certs, srv_pem), Pins)),
    {ok, _} = file:copy(GwPem, Rotating),
    ok = file:change_time(Rotating, {{2021, 1, 1}, {0, 0, 0}}),
    %% not yet refreshed: the new leaf is refused (fail closed)
    ?assertEqual(false, yuzu_gw_authz:check_peer(der(Certs, gw_pem), Pins)),
    ok = yuzu_gw_mgmt_pins:refresh(Pins),
    ?assertEqual({true, <<"yuzu-server">>},
                 yuzu_gw_authz:check_peer(der(Certs, gw_pem), Pins)),
    ?assertEqual(false,
                 yuzu_gw_authz:check_peer(der(Certs, srv_pem), Pins)).

app_env_entry_point(#{srv_pem := SrvPem} = Certs) ->
    Prev = application:get_env(yuzu_gw, mgmt_peer_pins),
    try
        application:set_env(yuzu_gw, mgmt_peer_pins, [{cert_file, SrvPem}]),
        ?assertEqual({true, <<"yuzu-server">>},
                     yuzu_gw_authz:check_mgmt_peer(der(Certs, srv_pem))),
        application:unset_env(yuzu_gw, mgmt_peer_pins),
        ?assertEqual(false,
                     yuzu_gw_authz:check_mgmt_peer(der(Certs, srv_pem)))
    after
        case Prev of
            {ok, V}   -> application:set_env(yuzu_gw, mgmt_peer_pins, V);
            undefined -> application:unset_env(yuzu_gw, mgmt_peer_pins)
        end
    end.

%%%-------------------------------------------------------------------
%%% Cert minting (openssl CLI — mirrors yuzu_gw_mtls_tests)
%%%-------------------------------------------------------------------

setup_certs() ->
    setup_certs(temp_base()).

temp_base() ->
    case [V || Name <- ["TMPDIR", "TEMP", "TMP"],
               V <- [os:getenv(Name)], V =/= false, V =/= ""] of
        [Base | _] -> Base;
        [] -> filename:basedir(user_cache, "yuzu_test")
    end.

%% setup_certs/0, then publish the srv leaf's file pin the way the running
%% gateway's watcher (yuzu_gw_mgmt_pins) would, so the cases that pin
%% `{cert_file, SrvPem}' find it: the check itself never reads the file.
setup_published() ->
    case setup_certs() of
        #{srv_pem := SrvPem} = Certs ->
            ok = yuzu_gw_mgmt_pins:refresh([{cert_file, SrvPem}]),
            Certs;
        Error ->
            Error
    end.

%% BaseDir is where the per-run 0700 directory is created, so a caller can
%% keep the files off a shared /tmp (for example under $TMPDIR).
%%
%% On an error return the directory is removed here, so a caller that gets
%% `{error, _}' has nothing to clean up (cleanup_certs/1 on an error is a no-op).
setup_certs(BaseDir) ->
    Rand = binary_to_list(binary:encode_hex(crypto:strong_rand_bytes(12))),
    Dir = filename:join([filename:absname(BaseDir), "yuzu_test_authz_" ++ Rand]),
    ok = filelib:ensure_dir(filename:join(Dir, "x")),
    _ = file:change_mode(Dir, 8#700),
    try create_certs(Dir)
    catch Class:Reason:Stack ->
        cleanup_certs(#{dir => Dir}),
        erlang:raise(Class, Reason, Stack)
    end.

create_certs(Dir) ->
    CaK = filename:join(Dir, "ca.key"),
    Ca  = filename:join(Dir, "ca.pem"),
    SrvExt = ext_file(Dir, "srv.ext",
        <<"subjectAltName=DNS:localhost,IP:127.0.0.1\n"
          "extendedKeyUsage=serverAuth,clientAuth\n"
          "basicConstraints=CA:FALSE\n">>),
    AgentExt = ext_file(Dir, "agent.ext",
        <<"subjectAltName=URI:yuzu://cafp/agent/agent-123\n"
          "extendedKeyUsage=clientAuth\n"
          "basicConstraints=CA:FALSE\n">>),
    Cmds =
        [["ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", CaK],
         ["req", "-x509", "-new", "-key", CaK, "-sha384", "-days", "1",
          "-subj", "/CN=Yuzu-Test-CA",
          "-addext", "basicConstraints=critical,CA:TRUE",
          "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", Ca]]
        ++ leaf_cmds(Dir, "srv", "/O=Yuzu/CN=Yuzu Default server", SrvExt, Ca, CaK)
        ++ leaf_cmds(Dir, "gw", "/O=Yuzu/CN=Yuzu Default gateway", SrvExt, Ca, CaK)
        ++ leaf_cmds(Dir, "agent", "/O=Yuzu/CN=agent-123", AgentExt, Ca, CaK)
        ++ leaf_cmds(Dir, "collide", "/O=Yuzu/CN=Yuzu Default server", AgentExt, Ca, CaK)
        %% self-signed: not CA-issued at all (`req -x509` takes -addext, not -extfile)
        ++ [["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out",
             filename:join(Dir, "selfs.key")],
            ["req", "-x509", "-new", "-key", filename:join(Dir, "selfs.key"),
             "-sha256", "-days", "1", "-subj", "/O=Yuzu/CN=Yuzu Default server",
             "-addext", "extendedKeyUsage=serverAuth", "-addext", "basicConstraints=CA:FALSE",
             "-out", filename:join(Dir, "selfs.pem")]],
    Out = #{dir => Dir,
            ca => Ca,
            srv_pem => filename:join(Dir, "srv.pem"),
            gw_pem => filename:join(Dir, "gw.pem"),
            agent_pem => filename:join(Dir, "agent.pem"),
            collide_pem => filename:join(Dir, "collide.pem"),
            selfs_pem => filename:join(Dir, "selfs.pem")},
    Result = case run_all(Cmds) of
        ok ->
            %% openssl mostly succeeds silently — verify the artifacts exist
            %% (same detection strategy as yuzu_gw_mtls_tests).
            Pems = [P || {K, P} <- maps:to_list(Out), K =/= dir],
            case lists:all(fun filelib:is_regular/1, Pems) of
                true  -> Out;
                false -> {error, {certs_not_written, Dir}}
            end;
        {error, _} = E ->
            E
    end,
    case Result of
        {error, _} -> cleanup_certs(#{dir => Dir}), Result;
        _          -> Result
    end.

%% @doc The test list a fixture returns in place of its TLS cases when
%% setup_certs/0,1 returned `{error, Why}'. EUnit has no skip primitive, so
%% the choices are no tests (the case count visibly drops, and the skip is
%% announced on the console) or a failing test. It fails when the environment
%% variable YUZU_REQUIRE_TLS_TESTS is `1'. The `linux' job of ci.yml sets it;
%% the Windows and macOS legs do not. A broken toolchain on a leg that sets it
%% cannot pass as a green run.
-spec certs_unavailable(string(), term()) -> [{string(), fun(() -> any())}].
certs_unavailable(Label, Why) ->
    Reason = lists:flatten(io_lib:format("~p", [Why])),
    case os:getenv("YUZU_REQUIRE_TLS_TESTS") of
        "1" ->
            [{Label ++ ": TLS tests are required (YUZU_REQUIRE_TLS_TESTS=1) but "
                       "the openssl certificates are unavailable: " ++ Reason,
              fun() -> erlang:error({tls_test_certificates_unavailable, Why}) end}];
        _ ->
            io:format(user, "SKIPPED ~s: openssl certificates unavailable: ~s~n",
                      [Label, Reason]),
            []
    end.

leaf_cmds(Dir, Name, Subj, Ext, Ca, CaK) ->
    Key = filename:join(Dir, Name ++ ".key"),
    Csr = filename:join(Dir, Name ++ ".csr"),
    Pem = filename:join(Dir, Name ++ ".pem"),
    [["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", Key],
     ["req", "-new", "-key", Key, "-subj", Subj, "-out", Csr],
     ["x509", "-req", "-in", Csr, "-CA", Ca, "-CAkey", CaK,
      "-CAcreateserial", "-days", "1", "-sha256", "-extfile", Ext, "-out", Pem]].

ext_file(Dir, Name, Content) ->
    Path = filename:join(Dir, Name),
    ok = file:write_file(Path, Content),
    Path.

cleanup_certs(#{dir := Dir}) ->
    case file:del_dir_r(Dir) of
        ok -> ok;
        {error, enoent} -> ok;
        {error, Why} -> error({certificate_cleanup_failed, Dir, Why})
    end;
cleanup_certs(_) -> ok.

run_all([]) -> ok;
run_all([Args | Rest]) ->
    case openssl(Args) of
        {ok, _} -> run_all(Rest);
        {error, _} = Error -> Error
    end.

%% Native argv preserves spaces, quotes and /CN subjects on every host. Never
%% return success based only on output text or on an artifact from an earlier command.
openssl(Args) ->
    case os:find_executable("openssl") of
        false -> {error, openssl_missing};
        Exe ->
            try open_port({spawn_executable, Exe},
                          [binary, use_stdio, stderr_to_stdout, exit_status, hide, {args, Args}]) of
                Port -> collect_openssl(Port, Args, [])
            catch error:Why -> {error, {openssl_start_failed, Args, Why}}
            end
    end.

%% This synchronous fixture has no independent timeout: closing a port does
%% not guarantee termination of the OS child. Run it under the gateway runner's
%% existing process-tree deadline, rather than returning while OpenSSL lives on.
collect_openssl(Port, Args, Output) ->
    receive
        {Port, {data, Data}} -> collect_openssl(Port, Args, [Data | Output]);
        {Port, {exit_status, Status}} ->
            Text = iolist_to_binary(lists:reverse(Output)),
            case Status of
                0 -> {ok, Text};
                _ -> {error, {openssl_failed, Status, Args, Text}}
            end
    end.

%% @private DER of the (first) certificate in the named PEM.
der(Certs, Which) ->
    {ok, Pem} = file:read_file(maps:get(Which, Certs)),
    [{'Certificate', Der, not_encrypted} | _] = public_key:pem_decode(Pem),
    Der.

%%%-------------------------------------------------------------------
%%% Toolchain canary + telemetry wiring (Gate 7 additions)
%%%-------------------------------------------------------------------

%% The cert-minting fixtures above SKIP (emit zero tests) when openssl is
%% absent — which would silently drop the CN-collision, EKU and pin
%% regression nets on a CI leg with a broken toolchain. This canary makes
%% that state loud: every leg that runs gateway eunit is expected to carry
%% openssl (Linux + Windows/MSYS2 both do).
openssl_available_canary_test() ->
    ?assertNotEqual(false, os:find_executable("openssl")).

%% gw-S1 regression: a badarg-class {spki_sha256, ...} entry (codepoints
%% > 255 — a pasted Unicode lookalike) must be SKIPPED like any other
%% malformed pin, never abort the pin walk and reject every peer.
badarg_class_pin_is_skipped_test_() ->
    {setup, fun setup_published/0, fun cleanup_certs/1,
     fun(Certs) ->
        case Certs of
            #{srv_pem := SrvPem} ->
                [{"unicode-junk pin skipped; valid co-pin still admits",
                  fun() ->
                      Der = der(Certs, srv_pem),
                      Pins = [{spki_sha256, [16#2010 | lists:duplicate(63, $a)]},
                              {cert_file, SrvPem}],
                      ?assertEqual({true, <<"yuzu-server">>},
                                   yuzu_gw_authz:check_peer(Der, Pins)),
                      %% and alone it fails CLOSED, not internal_error-open
                      ?assertEqual(false,
                                   yuzu_gw_authz:check_peer(
                                       Der, [{spki_sha256,
                                              [16#2010 | lists:duplicate(63, $a)]}]))
                  end}];
            _ -> []
        end
     end}.

%% sec-M1 closure evidence: every reject reason increments the Prometheus
%% counter through the REAL yuzu_gw_telemetry handler (event name, ?EVENTS
%% registration, handler clause, and metric declaration all exercised), and
%% an unresolved configured pin bumps the pin_unresolved counter.
telemetry_counter_test_() ->
    {setup,
     fun() ->
        {ok, Started} = application:ensure_all_started(prometheus),
        {ok, Started2} = application:ensure_all_started(telemetry),
        catch telemetry:detach(yuzu_gw_prometheus),
        ok = yuzu_gw_telemetry:setup(),
        Certs = setup_published(),
        {Certs, Started ++ Started2}
     end,
     fun({Certs, _}) ->
        catch telemetry:detach(yuzu_gw_prometheus),
        cleanup_certs(Certs)
     end,
     fun({Certs, _}) ->
        case Certs of
            #{srv_pem := SrvPem} ->
                [{"each reject reason lands on the counter with its label",
                  fun() ->
                      Der = der(Certs, srv_pem),
                      Cases =
                          [{<<"no_pins_configured">>,
                            fun() -> yuzu_gw_authz:check_peer(Der, []) end},
                           {<<"pin_mismatch">>,
                            fun() -> yuzu_gw_authz:check_peer(
                                         der(Certs, gw_pem), [{cert_file, SrvPem}]) end},
                           {<<"missing_server_auth_eku">>,
                            fun() -> yuzu_gw_authz:check_peer(
                                         der(Certs, agent_pem), [{cert_file, SrvPem}]) end},
                           {<<"bad_peer_cert">>,
                            fun() -> yuzu_gw_authz:check_peer(
                                         <<1, 2, 3>>, [{cert_file, SrvPem}]) end},
                           {<<"no_pins_resolved">>,
                            fun() -> yuzu_gw_authz:check_peer(
                                         Der, [{cert_file, "/nonexistent.pem"}]) end},
                           {<<"bad_pin_config">>,
                            fun() -> yuzu_gw_authz:check_peer(Der, not_a_list) end}],
                      lists:foreach(fun({Label, Fire}) ->
                          Before = counter_val(yuzu_gw_mgmt_auth_rejected_total, [Label]),
                          ?assertEqual(false, Fire()),
                          ?assertEqual(Before + 1,
                                       counter_val(yuzu_gw_mgmt_auth_rejected_total,
                                                   [Label]))
                      end, Cases)
                  end},
                 {"N4: one log line per reason per interval, every rejection counted",
                  fun() -> rejection_log_is_rate_limited(Certs, SrvPem) end},
                 {"unresolved configured pin bumps pin_unresolved",
                  fun() ->
                      Der = der(Certs, srv_pem),
                      Before = counter_val(yuzu_gw_mgmt_auth_pin_unresolved_total, []),
                      ?assertEqual({true, <<"yuzu-server">>},
                                   yuzu_gw_authz:check_peer(
                                       Der, [{spki_sha256, "zz"},
                                             {cert_file, SrvPem}])),
                      ?assertEqual(Before + 1,
                                   counter_val(yuzu_gw_mgmt_auth_pin_unresolved_total,
                                               []))
                  end}];
            _ -> []
        end
     end}.

%% N4: any holder of an install-CA certificate that reaches :50063 can make the
%% gateway refuse a stream, as often as it likes. The refusal is counted every
%% time, but logged at most once per reason per interval (the shared
%% yuzu_gw_safe_call limiter), and the next line says how many were not logged.
%% The stamp is held quiet around the burst so the interval cannot pass in the
%% middle of it: the counts are exact.
rejection_log_is_rate_limited(Certs, SrvPem) ->
    Der = der(Certs, srv_pem),
    GwDer = der(Certs, gw_pem),
    Kind = {mgmt_peer_rejected, no_pins_configured},
    %% Earlier cases in this module were limited too: one logged rejection of
    %% each reason takes any count they left, so the burst below starts at 0.
    _ = yuzu_gw_test_logs:capture(notice, fun() ->
        ok = yuzu_gw_safe_call:expire_limit(Kind),
        ok = yuzu_gw_safe_call:expire_limit({mgmt_peer_rejected, pin_mismatch}),
        false = yuzu_gw_authz:check_peer(Der, []),
        false = yuzu_gw_authz:check_peer(GwDer, [{cert_file, SrvPem}])
    end),
    ok = yuzu_gw_safe_call:expire_limit(Kind),
    ok = yuzu_gw_safe_call:expire_limit({mgmt_peer_rejected, pin_mismatch}),
    Before = counter_val(yuzu_gw_mgmt_auth_rejected_total, [<<"no_pins_configured">>]),
    Lines = fun(Out) -> [L || L <- Out, binary:match(L, <<"peer rejected">>) =/= nomatch] end,
    First = Lines(yuzu_gw_test_logs:capture(notice, fun() ->
        ?assertEqual(false, yuzu_gw_authz:check_peer(Der, [])),
        ok = yuzu_gw_safe_call:hold_limit(Kind),
        [?assertEqual(false, yuzu_gw_authz:check_peer(Der, [])) || _ <- lists:seq(1, 50)],
        %% another reason is limited on its own: its first line still logs
        ?assertEqual(false, yuzu_gw_authz:check_peer(GwDer, [{cert_file, SrvPem}]))
    end)),
    ?assertMatch([_, _], First),
    [NoPins, Mismatch] = First,
    ?assertNotEqual(nomatch, binary:match(NoPins, <<"no_pins_configured">>)),
    ?assertEqual(nomatch, binary:match(NoPins, <<"suppressed">>)),
    ?assertNotEqual(nomatch, binary:match(Mismatch, <<"pin_mismatch">>)),
    %% the counter saw all 51
    ?assertEqual(Before + 51,
                 counter_val(yuzu_gw_mgmt_auth_rejected_total, [<<"no_pins_configured">>])),
    %% the interval passes: the next line carries the count, and takes it
    ok = yuzu_gw_safe_call:expire_limit(Kind),
    Next = Lines(yuzu_gw_test_logs:capture(notice, fun() ->
        ?assertEqual(false, yuzu_gw_authz:check_peer(Der, []))
    end)),
    ?assertMatch([_], Next),
    ?assertNotEqual(nomatch, binary:match(hd(Next), <<"(50 similar line(s) suppressed">>)),
    ok = yuzu_gw_safe_call:expire_limit(Kind),
    Last = Lines(yuzu_gw_test_logs:capture(notice, fun() ->
        ?assertEqual(false, yuzu_gw_authz:check_peer(Der, []))
    end)),
    ?assertMatch([_], Last),
    ?assertEqual(nomatch, binary:match(hd(Last), <<"suppressed">>)).

counter_val(Name, Labels) ->
    case prometheus_counter:value(Name, Labels) of
        undefined -> 0;
        V -> V
    end.
