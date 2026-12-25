%%%-------------------------------------------------------------------
%%% @doc The first test of every gateway EUnit shard (#10979).
%%%
%%% Each shard (scripts/test_gateway.py `eunit --shard K/N`) is one BEAM, and
%%% the first module in it to use the gRPC stack used to pay that stack's
%%% one-off first-use cost inside its own tests. The cost is code loading
%%% (gun, cowboy, cowlib, ranch, ssl, public_key, crypto, yuzu_gw) more than TLS
%%% itself: with the BEAM pinned to one CPU beside 12 busy loops, loading those
%%% modules took about 60 s and the first TLS handshake after them about 1 s; the
%%% whole warm-up took 67-82 s over six runs. A first case with
%%% EUnit's 5 s default was cancelled, and EUnit then cancelled every later case
%%% in its fixture. The 12-25 TSan nightly lost a fixture that way; on one
%%% loaded CPU the first TLS or plaintext case of yuzu_grpc_client_tls_tests,
%%% yuzu_gw_mtls_tests and yuzu_grpc_wire_tests was cancelled the same way.
%%%
%%% gateway/eunit_shard.config.script puts warm_up/0 ahead of the shard's
%%% modules, so each shard pays that cost once, under a bound of its own,
%%% before any module's tests run. scripts/ci/check-gateway-eunit-order.sh
%%% reads the same config script and so runs it too. The whole-suite
%%% `rebar3 eunit --dir apps/yuzu_gw/test` run does not, and that run is not
%%% only local: the build-gateway job of .github/workflows/release.yml runs it
%%% as a release gate, so there a module other than the two that warm
%%% themselves (yuzu_grpc_client_tls_tests, yuzu_gw_mtls_tests) can still pay
%%% the first-use cost inside its own tests. A shard also starts with ssl
%%% running and these modules loaded, so a module that forgets to start ssl
%%% itself passes in a shard and the reverse-order check, and can fail only in the
%%% whole-suite run.
%%%
%%% warm_up/0 never asserts and always returns ok: a shard's own tests own every
%%% assertion, and a warm-up that fails, hangs or crashes leaves them to report
%%% the real fault. It runs in a process of its own under ?DEADLINE_MS, is killed
%%% if it overruns, and prints one line saying how long it took and how far it
%%% got. Each application's modules are loaded in a separate call, the most
%%% costly first, so a warm-up cut short keeps the applications it finished
%%% (the modules of the one it was loading when killed load later, on first use).
%%%
%%% It loads yuzu_gw's modules but does not start yuzu_gw: several modules stop
%%% and start that application with their own environment. It starts only what
%%% the TLS fixtures start for themselves (crypto, ssl and their dependencies).
%%%
%%% Because warm_up/0 cannot fail, yuzu_gw_eunit_prelude_tests calls run/1
%%% directly and asserts that every load succeeded, that a module of each
%%% application is loaded afterwards and that the handshake exchanged its bytes,
%%% so the warm-up cannot quietly stop doing anything. A shard's prelude entry
%%% always passes, so scripts/test_gateway.py leaves it out of the shard's
%%% zero-executed check (#4800): a shard whose modules ran nothing still fails.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_eunit_prelude).

-export([warm_up/0, run/1]).

%% Above the 67-82 s measured for the whole warm-up in a bare VM pinned to one
%% CPU beside 12 busy loops. Inside a real rebar3 shard (about 580 modules loaded
%% and 440 processes) the same loading runs 8-10 times slower, so on a heavily
%% contended runner the warm-up can stop at this deadline part-way and leave the
%% rest of the cost to the first user. It is deliberately not raised further:
%% a longer deadline spends more of the wrapper's 540 s shard budget on a warm-up
%% that may still not finish, while a warm-up cut short only moves the remaining
%% loading to its first use, which the TLS fixtures' own warm-ups and bounded
%% cases absorb. The config script's EUnit timeout, and
%% every timeout in yuzu_gw_eunit_prelude_tests, sit above this
%% (tests/test_gateway_eunit_shards.py).
-define(DEADLINE_MS, 150000).

%% The most costly to load first (measured, same setup): gun, cowboy and cowlib
%% were about 13 s each, ssl, public_key and ranch 3-6 s, crypto under 1 s.
-define(EARLY_APPS, [gun, cowboy, cowlib, ranch, ssl, public_key, crypto]).
-define(LATE_APPS, [yuzu_gw]).
%% Each blocking step of the handshake gets this much, well inside ?DEADLINE_MS.
-define(STEP_TIMEOUT_MS, 30000).

warm_up() ->
    T0 = erlang:monotonic_time(millisecond),
    Parent = self(),
    {Pid, Ref} = spawn_monitor(fun() -> exit({done, run(Parent)}) end),
    Outcome = wait(Pid, Ref, T0 + ?DEADLINE_MS, started),
    io:format(user, "~n[gateway eunit prelude] ~p ms: ~P~n",
              [erlang:monotonic_time(millisecond) - T0, summary(Outcome), 12]),
    ok.

%% One short term for the log line: which loads failed, and the handshake.
summary(#{loaded := Loaded, handshake := Handshake}) ->
    {done, [{failed_loads, [A || {A, R} <- Loaded, R =/= ok]}, {handshake, Handshake}]};
summary(Other) ->
    Other.

wait(Pid, Ref, Deadline, Step) ->
    Left = max(0, Deadline - erlang:monotonic_time(millisecond)),
    receive
        {prelude_step, Pid, Next} ->
            wait(Pid, Ref, Deadline, Next);
        {'DOWN', Ref, process, Pid, {done, Report}} ->
            Report;
        {'DOWN', Ref, process, Pid, Other} ->
            {crashed, Step, Other}
    after Left ->
        exit(Pid, kill),
        receive {'DOWN', Ref, process, Pid, _} -> ok end,
        {deadline, Step}
    end.

%% The warm-up itself. Returns what it did; never raises. Reports each step to
%% `Notify' (a pid, or `none') so a caller that kills it can say where it was.
-spec run(pid() | none) -> #{loaded := [{atom(), term()}], handshake := term()}.
run(Notify) ->
    Early = [load_app(Notify, A) || A <- ?EARLY_APPS],
    step(Notify, handshake),
    Handshake = try handshake() catch C:R -> {C, R} end,
    Late = [load_app(Notify, A) || A <- ?LATE_APPS],
    step(Notify, done),
    #{loaded => Early ++ Late, handshake => Handshake}.

step(none, _) -> ok;
step(Pid, Step) -> Pid ! {prelude_step, self(), Step}, ok.

load_app(Notify, App) ->
    step(Notify, {loading, App}),
    Result = try
                 case application:load(App) of
                     ok -> ok;
                     {error, {already_loaded, App}} -> ok;
                     {error, _} = E -> throw(E)
                 end,
                 {ok, Mods} = application:get_key(App, modules),
                 code:ensure_modules_loaded(Mods)
             catch
                 throw:Err -> Err;
                 C:R -> {C, R}
             end,
    {App, Result}.

%% One TLS 1.2 handshake with mutual authentication on 127.0.0.1, one byte each
%% way; returns {exchanged, <<"q">>}, the byte the client received. The
%% certificates are made in memory, so no openssl and no files. They are EC
%% P-256 signed with SHA-256: OTP's default pkix_test_data chain fails a TLS 1.2
%% handshake with no_suitable_signature_algorithm (see the header of
%% yuzu_gw_tls_files_tests). The acceptor is monitored, not linked, and ends
%% normally whatever happens to the handshake, so a failed or killed warm-up
%% leaves no crash report behind it.
handshake() ->
    {ok, _} = application:ensure_all_started(ssl),
    #{server_config := ServerOpts, client_config := ClientOpts} =
        public_key:pkix_test_data(#{server_chain => chain(), client_chain => chain()}),
    Common = [{versions, ['tlsv1.2']}, {verify, verify_peer}, {active, false}, {mode, binary}],
    {ok, Listen} = ssl:listen(0, [{ip, {127, 0, 0, 1}}, {fail_if_no_peer_cert, true}
                                  | Common ++ ServerOpts]),
    try
        {ok, {_, Port}} = ssl:sockname(Listen),
        Self = self(),
        {Acceptor, AccRef} = spawn_monitor(fun() -> accept(Listen, Self) end),
        try
            {ok, Client} = ssl:connect({127, 0, 0, 1}, Port,
                                       [{server_name_indication, disable} | Common ++ ClientOpts],
                                       ?STEP_TIMEOUT_MS),
            try
                ok = ssl:send(Client, <<"p">>),
                {ok, Got} = ssl:recv(Client, 1, ?STEP_TIMEOUT_MS),
                receive
                    {served, Acceptor} -> {exchanged, Got};
                    {'DOWN', AccRef, process, Acceptor, Why} -> {acceptor, Why}
                after ?STEP_TIMEOUT_MS -> acceptor_silent
                end
            after
                ssl:close(Client)
            end
        after
            Acceptor ! close,
            erlang:demonitor(AccRef, [flush]),
            receive {served, Acceptor} -> ok after 0 -> ok end
        end
    after
        ssl:close(Listen)
    end.

accept(Listen, Parent) ->
    Served = try
                 {ok, T} = ssl:transport_accept(Listen, ?STEP_TIMEOUT_MS),
                 {ok, S} = ssl:handshake(T, ?STEP_TIMEOUT_MS),
                 {ok, <<"p">>} = ssl:recv(S, 1, ?STEP_TIMEOUT_MS),
                 ok = ssl:send(S, <<"q">>),
                 Parent ! {served, self()},
                 {ok, S}
             catch _:Why -> {failed, Why}
             end,
    case Served of
        {ok, Sock} ->
            receive close -> ok after ?STEP_TIMEOUT_MS -> ok end,
            _ = ssl:close(Sock),
            ok;
        {failed, _} ->
            ok
    end.

chain() ->
    Ec = [{digest, sha256}, {key, {namedCurve, secp256r1}}],
    #{root => Ec, intermediates => [Ec], peer => Ec}.
