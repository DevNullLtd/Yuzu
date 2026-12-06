%%%-------------------------------------------------------------------
%%% @doc Server-side TLS handshake on an accepted gen_tcp socket that leaves the
%%% connection to kernel TLS (spike, 2026-10-28; the N1 design of the private
%%% wiki page openssl-ktls). OpenSSL runs in the NIF over memory BIOs: this
%%% module reads whole TLS records with gen_tcp and sends what the NIF returns.
%%% When the handshake is done the NIF programs kTLS on the socket's fd and
%%% frees its OpenSSL state, so the socket is then an ordinary passive gen_tcp
%%% socket carrying plaintext, and nothing TLS-related is held per connection
%%% except about 4 KB of kernel memory.
%%%
%%% Order of the handover (both: TCP_ULP is only accepted on an ESTABLISHED
%%% socket, and the peer may close as soon as it has our Finished):
%%%   TLS 1.2  ULP, RX, then our last flight (CCS + Finished, already encrypted
%%%            by OpenSSL), then TX (else the kernel would encrypt it again).
%%%   TLS 1.3  when our Finished has gone (tx_ready): ULP, TX; when the client's
%%%            Finished is in: RX.
%%% Only whole records are read, so no byte meant for the kernel is consumed.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_ktls).
-export([new_ctx/1, handshake/3, stats/0, ktls_ciphers/0]).

-define(MAX_RECORD, 16384 + 2048).
%% A handshake is about 6 records each way; a peer that sends more is refused.
-define(MAX_RECORDS, 32).
-define(KTLS_CIPHERS, ["ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-GCM-SHA384"]).
%% counters: 1 ok, 2 handshake refused (TLS), 3 timeout/closed, 4 kernel install failed
-define(STATS, {?MODULE, stats}).

%% @doc The TLS 1.2 suites the kernel handover supports.
-spec ktls_ciphers() -> [string()].
ktls_ciphers() -> ?KTLS_CIPHERS.

%% @doc A server context for a listener's `tls' map. The suites are the map's
%% `ciphers' (or the given defaults) that kTLS supports; none is a refusal.
-spec new_ctx(#{certfile := iodata(), keyfile := iodata(), ciphers := [string()], _ => _}) ->
          {ok, yuzu_gw_ktls_nif:ctx()} | {error, term()}.
new_ctx(#{certfile := Cert, keyfile := Key, ciphers := Wanted} = Tls) ->
    Version = maps:get(version, Tls, 12),
    case yuzu_gw_ktls_nif:loaded() of
        true ->
            case [C || C <- Wanted, is_list(C), lists:member(C, ?KTLS_CIPHERS)] of
                [] -> {error, {no_ktls_cipher, Wanted}};
                Suites ->
                    ensure_stats(),
                    yuzu_gw_ktls_nif:ctx_new(Cert, Key, lists:join($:, Suites), Version)
            end;
        {false, Why} ->
            {error, {ktls_nif_not_loaded, Why}}
    end.

%% @doc Run the handshake on Sock (passive, binary) and hand it to the kernel.
-spec handshake(gen_tcp:socket(), yuzu_gw_ktls_nif:ctx(), timeout()) -> ok | {error, term()}.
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
        ok ?= install(Conn, Fd, ulp),
        ok ?= install(Conn, Fd, tx),
        loop(Sock, Fd, Conn, Deadline, done, N)
    end;
next(Sock, Fd, Conn, Deadline, done, N, {continue, <<>>}) ->
    loop(Sock, Fd, Conn, Deadline, done, N);
next(Sock, Fd, Conn, _Deadline, pending, _N, {done, Out, #{version := <<"TLSv1.2">>}}) ->
    maybe
        ok ?= install(Conn, Fd, ulp),
        ok ?= install(Conn, Fd, rx),
        ok ?= tag(last_flight, send(Sock, Out)),
        install(Conn, Fd, tx)
    end;
next(_Sock, Fd, Conn, _Deadline, done, _N, {done, <<>>, #{version := <<"TLSv1.3">>}}) ->
    install(Conn, Fd, rx);
next(Sock, _Fd, _Conn, _Deadline, _, _N, {error, Reason, Alert}) ->
    %% the peer is told why (handshake_failure, no_application_protocol, ...)
    _ = send(Sock, Alert),
    {error, {tls, Reason}};
next(_Sock, _Fd, _Conn, _Deadline, Tx, _N, Other) ->
    {error, {tls, {unexpected, Tx, element(1, Other)}}}.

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

index(ok) -> 1;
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
