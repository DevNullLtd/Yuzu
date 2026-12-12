%%%-------------------------------------------------------------------
%%% @doc Server-side TLS handshake on an accepted gen_tcp socket that leaves the
%%% connection to kernel TLS: the agent listener's `tls => #{ktls => true}'
%%% (yuzu_grpc_listener). OpenSSL runs in the NIF (yuzu_gw_ktls_nif) over memory
%%% BIOs: this module reads whole TLS records with gen_tcp and sends what the
%%% NIF returns. When the handshake is done the NIF programs kTLS on the
%%% socket's fd and frees its OpenSSL state, so the socket is then an ordinary
%%% passive gen_tcp socket carrying plaintext, and nothing TLS-related is held
%%% per connection except about 4 KB of kernel memory when idle (and, on a witnessing
%%% listener, the client's leaf certificate, see yuzu_gw_ktls_transport).
%%%
%%% Order of the handover (both: TCP_ULP is only accepted on an ESTABLISHED
%%% socket, and the peer may close as soon as it has our Finished):
%%%   TLS 1.2  ULP, RX, then our last flight (CCS + Finished, already encrypted
%%%            by OpenSSL), then TX (else the kernel would encrypt it again).
%%%   TLS 1.3  when our Finished has gone (tx_ready): ULP, TX; when the client's
%%%            Finished is in: RX.
%%% Only whole records are read, so no byte meant for the kernel is consumed.
%%%
%%% What differs from the OTP ssl path, by design: TLS 1.2 with the
%%% AES-256-GCM suites only (ktls_ciphers/0; the agents' suite is
%%% ECDHE-ECDSA-AES256-GCM-SHA384); no session resumption, tickets or
%%% renegotiation (as on the ssl path); after the handover a TLS alert,
%%% close_notify or renegotiation request from the peer reads as `{error, eio}'
%%% and the connection is closed; the gateway sends no close_notify when it
%%% closes. The server context is built once per listener start and rebuilt
%%% when the certificate, key or CA file changes (yuzu_grpc_listener).
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_ktls).
-export([new_ctx/1, handshake/3, stats/0, ktls_ciphers/0, probe_kernel/0, files_token/1]).

-define(MAX_RECORD, 16384 + 2048).
%% A handshake is about 6 records each way; a peer that sends more is refused.
-define(MAX_RECORDS, 32).
-define(KTLS_CIPHERS, ["ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-GCM-SHA384"]).
%% The agent listener is TLS 1.2 only, on both paths (yuzu_grpc_listener:ssl_opts/1).
-define(VERSION, 12).
%% counters: 1 ok, 2 handshake refused (TLS), 3 timeout/closed, 4 kernel install failed
-define(STATS, {?MODULE, stats}).

%% @doc The TLS 1.2 suites the kernel handover supports.
-spec ktls_ciphers() -> [string()].
ktls_ciphers() -> ?KTLS_CIPHERS.

%% @doc A server context for a listener's `tls' map (its `ciphers' set, the
%% listener's defaults applied). The suites are the map's `ciphers' that kTLS
%% supports; none is a refusal. `witness_client_cert => true' requests a client
%% certificate naming the CAs of `cacertfile', and never judges it.
-spec new_ctx(#{certfile := file:filename_all(), keyfile := file:filename_all(),
                ciphers := [string()], _ => _}) ->
          {ok, yuzu_gw_ktls_nif:ctx()} | {error, term()}.
new_ctx(#{certfile := Cert, keyfile := Key, ciphers := Wanted} = Tls) ->
    Witness = maps:get(witness_client_cert, Tls, false) =:= true,
    CaCert = maps:get(cacertfile, Tls, ""),
    case yuzu_gw_ktls_nif:loaded() of
        true ->
            case [C || C <- Wanted, is_list(C), lists:member(C, ?KTLS_CIPHERS)] of
                [] -> {error, {no_ktls_cipher, Wanted}};
                Suites ->
                    ensure_stats(),
                    case yuzu_gw_ktls_nif:ctx_new(Cert, Key, lists:join($:, Suites), ?VERSION,
                                                  CaCert, Witness) of
                        {ok, Ctx} -> {ok, Ctx};
                        {error, Why} -> {error, {ktls_ctx, Why}}
                    end
            end;
        {false, Why} ->
            {error, {ktls_nif_not_loaded, Why}}
    end.

%% @doc Can this host hand a connection to kernel TLS? Sets TCP_ULP "tls" on
%% one end of a loopback connection of its own (the same call every handshake
%% makes), so a kernel without the tls module, or one that will not load it
%% for this process, is found when the listener starts, not on every agent.
%% It also refuses a VM-wide `delay_send' default (`ktls_delay_send').
-spec probe_kernel() -> ok | {error, term()}.
probe_kernel() ->
    case gen_tcp:listen(0, [binary, {active, false}, {ip, {127, 0, 0, 1}}]) of
        {ok, L} ->
            try
                {ok, Port} = inet:port(L),
                {ok, C} = gen_tcp:connect({127, 0, 0, 1}, Port, [binary, {active, false}], 5000),
                try
                    {ok, A} = gen_tcp:accept(L, 5000),
                    try
                        {ok, Fd} = inet:getfd(A),
                        %% an accepted socket of a listen socket opened with
                        %% the VM's defaults: delay_send set there (kernel
                        %% inet_default_listen_options) would make flushed/1
                        %% refuse every handshake, so refuse the listener
                        case {inet:getopts(A, [delay_send]),
                              yuzu_gw_ktls_nif:probe_ulp(Fd)} of
                            {{ok, [{delay_send, true}]}, _} -> {error, ktls_delay_send};
                            {_, ok} -> ok;
                            {_, {error, Errno}} -> {error, {ktls_kernel_refused, Errno}}
                        end
                    after
                        gen_tcp:close(A)
                    end
                after
                    gen_tcp:close(C)
                end
            catch
                error:{badmatch, {error, E}} -> {error, {ktls_probe, E}};
                error:nif_not_loaded -> {error, ktls_nif_not_loaded}
            after
                gen_tcp:close(L)
            end;
        {error, E} ->
            {error, {ktls_probe, E}}
    end.

%% @doc A token that changes when any of the context's files change: the
%% SHA-256 of the bytes of certfile, keyfile and (when witnessing) cacertfile,
%% or `unreadable' when one cannot be read now.
-spec files_token(map()) -> binary() | unreadable.
files_token(Tls) ->
    Files = [maps:get(certfile, Tls), maps:get(keyfile, Tls)]
        ++ case maps:get(witness_client_cert, Tls, false) of
               true -> [maps:get(cacertfile, Tls)];
               _ -> []
           end,
    try
        crypto:hash_final(
          lists:foldl(fun(F, H) ->
                              {ok, Bin} = file:read_file(F, [raw]),
                              crypto:hash_update(H, Bin)
                      end, crypto:hash_init(sha256), Files))
    catch
        error:{badmatch, {error, _}} -> unreadable
    end.

%% @doc Run the handshake on Sock (passive, binary) and hand it to the kernel.
%% Returns the client's leaf certificate (DER), or `undefined' when none was
%% requested or none was presented.
-spec handshake(gen_tcp:socket(), yuzu_gw_ktls_nif:ctx(), timeout()) ->
          {ok, binary() | undefined} | {error, term()}.
handshake(Sock, Ctx, Timeout) ->
    Deadline = erlang:monotonic_time(millisecond) + timeout_ms(Timeout),
    Result = case {inet:getfd(Sock), yuzu_gw_ktls_nif:conn_new(Ctx)} of
                 {{ok, Fd}, {ok, Conn}} ->
                     R = loop(Sock, Fd, Conn, Deadline, pending, 0),
                     ok = yuzu_gw_ktls_nif:wipe(Conn),
                     R;
                 {{error, _} = E, _} -> E;
                 {_, {error, _} = E} -> E
             end,
    count(Result),
    Result.

timeout_ms(infinity) -> 3600000;
timeout_ms(T) -> T.

%% Tx: pending | done (TLS 1.3 only: the kernel already owns the transmit side)
loop(_Sock, _Fd, _Conn, _Deadline, _Tx, N) when N >= ?MAX_RECORDS ->
    {error, {tls, too_many_records}};
loop(Sock, Fd, Conn, Deadline, Tx, N) ->
    case recv_record(Sock, Deadline) of
        {ok, Record} -> next(Sock, Fd, Conn, Deadline, Tx, N + 1, yuzu_gw_ktls_nif:step(Conn, Record));
        {error, _} = E -> E
    end.

next(Sock, Fd, Conn, Deadline, pending, N, {continue, Out}) ->
    case send(Sock, Out) of
        ok -> loop(Sock, Fd, Conn, Deadline, pending, N);
        E -> E
    end;
next(Sock, Fd, Conn, Deadline, pending, N, {tx_ready, Out}) ->
    maybe
        ok ?= send(Sock, Out),
        ok ?= flushed(Sock),
        ok ?= install(Conn, Fd, ulp),
        ok ?= install(Conn, Fd, tx),
        loop(Sock, Fd, Conn, Deadline, done, N)
    end;
next(Sock, Fd, Conn, Deadline, done, N, {continue, <<>>}) ->
    loop(Sock, Fd, Conn, Deadline, done, N);
next(Sock, Fd, Conn, _Deadline, pending, _N, {done, Out, #{version := <<"TLSv1.2">>} = Info}) ->
    maybe
        ok ?= install(Conn, Fd, ulp),
        ok ?= install(Conn, Fd, rx),
        ok ?= tag(last_flight, send(Sock, Out)),
        ok ?= flushed(Sock),
        ok ?= install(Conn, Fd, tx),
        {ok, maps:get(peer_cert, Info)}
    end;
next(_Sock, Fd, Conn, _Deadline, done, _N, {done, <<>>, #{version := <<"TLSv1.3">>} = Info}) ->
    maybe
        ok ?= install(Conn, Fd, rx),
        {ok, maps:get(peer_cert, Info)}
    end;
next(Sock, _Fd, _Conn, _Deadline, _, _N, {error, Reason, Alert}) ->
    %% the peer is told why (handshake_failure, no_application_protocol, ...)
    _ = send(Sock, Alert),
    {error, {tls, Reason}};
next(_Sock, _Fd, _Conn, _Deadline, Tx, _N, Other) ->
    {error, {tls, {unexpected, Tx, element(1, Other)}}}.

%% gen_tcp:send/2 returns once the inet driver has the bytes, not once the
%% kernel does: any still queued in the driver (a full send buffer, or
%% delay_send) would be written AFTER TLS_TX is installed and so be encrypted a
%% second time as application data. inet:getstat/2 is ordered behind the
%% driver's queue, so send_pend 0 here means the flight is in the kernel.
%% A refusal is counted under `closed' (the peer is not reading), not as a
%% kernel install failure.
flushed(Sock) ->
    case inet:getstat(Sock, [send_pend]) of
        {ok, [{send_pend, 0}]} -> ok;
        {ok, _} -> {error, send_pending};
        {error, _} = E -> E
    end.

install(Conn, Fd, Which) ->
    case yuzu_gw_ktls_nif:install(Conn, Fd, Which) of
        ok -> ok;
        {error, E} -> {error, {install, Which, E}}
    end.

%% Exactly one record (5-byte header + body): what follows belongs to the kernel.
recv_record(Sock, Deadline) ->
    maybe
        {ok, <<_Type, 3, _Minor, Len:16>> = Hdr} ?= recv(Sock, 5, Deadline),
        true ?= Len =< ?MAX_RECORD orelse {error, {tls, record_too_large}},
        {ok, Body} ?= recv(Sock, Len, Deadline),
        {ok, <<Hdr/binary, Body/binary>>}
    else
        {ok, _Bad} -> {error, {tls, bad_record_header}};
        Other -> Other
    end.

recv(_Sock, 0, _Deadline) -> {ok, <<>>};
recv(Sock, N, Deadline) ->
    case Deadline - erlang:monotonic_time(millisecond) of
        Left when Left > 0 -> gen_tcp:recv(Sock, N, Left);
        _ -> {error, timeout}
    end.

send(_Sock, <<>>) -> ok;
send(Sock, Bin) -> gen_tcp:send(Sock, Bin).

tag(_, ok) -> ok;
tag(Step, {error, R}) -> {error, {Step, R}}.

ensure_stats() ->
    case persistent_term:get(?STATS, undefined) of
        undefined -> persistent_term:put(?STATS, counters:new(4, [write_concurrency]));
        _ -> ok
    end.

count(Result) ->
    case persistent_term:get(?STATS, undefined) of
        undefined -> ok;
        C -> counters:add(C, index(Result), 1)
    end.

index({ok, _}) -> 1;
index({error, {tls, _}}) -> 2;
index({error, {install, _, _}}) -> 4;
index({error, _}) -> 3.

%% @doc Handshakes since boot: ok, refused by TLS, timed out or closed, kernel
%% install failed.
-spec stats() -> #{ok | tls_refused | closed | install_failed => non_neg_integer()}.
stats() ->
    case persistent_term:get(?STATS, undefined) of
        undefined -> #{};
        C -> #{ok => counters:get(C, 1), tls_refused => counters:get(C, 2),
               closed => counters:get(C, 3), install_failed => counters:get(C, 4)}
    end.
