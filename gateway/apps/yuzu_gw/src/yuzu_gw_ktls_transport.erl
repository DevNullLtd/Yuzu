%%%-------------------------------------------------------------------
%%% @doc A Ranch transport for the kTLS agent listener (spike, 2026-10-28):
%%% ranch_tcp, except that the handshake runs TLS in yuzu_gw_ktls and hands
%%% the socket to kernel TLS. After it the socket is a plain gen_tcp socket,
%%% so Cowboy runs its cleartext HTTP/2 path over it (name/0 is `tcp', and
%%% cowboy_http2 then asks no ssl:peercert: the listener requests no client
%%% certificate). secure/0 is true because the connection is TLS.
%%%
%%% The server context is one per node, set by the listener before it binds
%%% (set_ctx/1) and read in handshake/2,3: Ranch gives a transport only the
%%% socket there. yuzu_grpc_listener refuses a second kTLS listener.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_ktls_transport).
-behaviour(ranch_transport).

-export([set_ctx/2, clear_ctx/1, owner/0]).
-export([name/0, secure/0, messages/0, listen/1, accept/2, handshake/2, handshake/3,
         handshake_continue/2, handshake_continue/3, handshake_cancel/1, connect/3, connect/4,
         recv/3, recv_proxy_header/2, send/2, sendfile/2, sendfile/4, sendfile/5, setopts/2,
         getopts/2, getstat/1, getstat/2, controlling_process/2, peername/1, sockname/1,
         shutdown/2, close/1, cleanup/1, format_error/1]).

-define(KEY, {?MODULE, ctx}).

%% @doc Install the node's kTLS server context, owned by Owner (the listener).
-spec set_ctx(pid(), yuzu_gw_ktls_nif:ctx()) -> ok.
set_ctx(Owner, Ctx) -> persistent_term:put(?KEY, {Owner, Ctx}).

-spec clear_ctx(pid()) -> ok.
clear_ctx(Owner) ->
    case persistent_term:get(?KEY, undefined) of
        {Owner, _} -> _ = persistent_term:erase(?KEY), ok;
        _ -> ok
    end.

%% @doc The listener that owns the context, if any.
-spec owner() -> pid() | undefined.
owner() ->
    case persistent_term:get(?KEY, undefined) of
        {Owner, _} -> Owner;
        undefined -> undefined
    end.

name() -> tcp.
secure() -> true.
messages() -> ranch_tcp:messages().
listen(Opts) -> ranch_tcp:listen(Opts).
accept(LSocket, Timeout) -> ranch_tcp:accept(LSocket, Timeout).

handshake(CSocket, Timeout) -> handshake(CSocket, [], Timeout).
handshake(CSocket, _Opts, Timeout) ->
    case persistent_term:get(?KEY, undefined) of
        {_Owner, Ctx} ->
            case yuzu_gw_ktls:handshake(CSocket, Ctx, Timeout) of
                ok -> {ok, CSocket};
                {error, _} = E -> E
            end;
        undefined ->
            {error, no_ktls_context}
    end.

handshake_continue(CSocket, _Timeout) -> {ok, CSocket}.
handshake_continue(CSocket, _Opts, _Timeout) -> {ok, CSocket}.
handshake_cancel(_CSocket) -> ok.
connect(Host, Port, Opts) -> ranch_tcp:connect(Host, Port, Opts).
connect(Host, Port, Opts, Timeout) -> ranch_tcp:connect(Host, Port, Opts, Timeout).
recv(Socket, Length, Timeout) -> ranch_tcp:recv(Socket, Length, Timeout).
recv_proxy_header(Socket, Timeout) -> ranch_tcp:recv_proxy_header(Socket, Timeout).
send(Socket, Packet) -> ranch_tcp:send(Socket, Packet).
%% kTLS TX encrypts what sendfile(2) writes, so ranch_tcp's is correct here.
sendfile(Socket, File) -> ranch_tcp:sendfile(Socket, File).
sendfile(Socket, File, Offset, Bytes) -> ranch_tcp:sendfile(Socket, File, Offset, Bytes).
sendfile(Socket, File, Offset, Bytes, Opts) -> ranch_tcp:sendfile(Socket, File, Offset, Bytes, Opts).
setopts(Socket, Opts) -> ranch_tcp:setopts(Socket, Opts).
getopts(Socket, Opts) -> ranch_tcp:getopts(Socket, Opts).
getstat(Socket) -> ranch_tcp:getstat(Socket).
getstat(Socket, Opts) -> ranch_tcp:getstat(Socket, Opts).
controlling_process(Socket, Pid) -> ranch_tcp:controlling_process(Socket, Pid).
peername(Socket) -> ranch_tcp:peername(Socket).
sockname(Socket) -> ranch_tcp:sockname(Socket).
shutdown(Socket, How) -> ranch_tcp:shutdown(Socket, How).
close(Socket) -> ranch_tcp:close(Socket).
cleanup(Opts) -> ranch_tcp:cleanup(Opts).
format_error(Reason) -> ranch_tcp:format_error(Reason).
