%%%-------------------------------------------------------------------
%%% @doc A Ranch transport for the kTLS agent listener: ranch_tcp, except that
%%% the handshake runs TLS in yuzu_gw_ktls and hands the socket to kernel TLS.
%%% After it the socket is a plain gen_tcp socket, so Cowboy runs its cleartext
%%% HTTP/2 path over it (name/0 is `tcp'). secure/0 is true because the
%%% connection is TLS.
%%%
%%% The PROXY header (origin `proxy_protocol') is read by ranch_tcp before the
%%% handshake, as on the ssl path, so a client certificate still reaches the
%%% gateway behind a PROXY-protocol load balancer.
%%%
%%% The client certificate. Because name/0 is not `ssl', cowboy_http2 asks for
%%% no peer certificate and every request's `cert' is `undefined'. On a
%%% witnessing listener the handshake instead leaves the client's leaf (DER) in
%%% the process dictionary of the process that ran it, which is the Cowboy
%%% connection process (cowboy_clear calls ranch:handshake/1 itself), and
%%% yuzu_grpc_stream_h, whose stream callbacks run in that same process, reads
%%% it with peer_cert/0. Nothing else is kept per connection.
%%%
%%% The server context is one per node, set by the listener before it binds
%%% (set_ctx/2) and replaced when its files change; it is read in handshake/2,3,
%%% because Ranch gives a transport only the socket there. yuzu_grpc_listener
%%% refuses a second kTLS listener.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_ktls_transport).
-behaviour(ranch_transport).

-export([set_ctx/2, clear_ctx/1, owner/0, ready/0, kernel_ok/0, set_kernel_ok/1, peer_cert/0]).
-export([name/0, secure/0, messages/0, listen/1, accept/2, handshake/2, handshake/3,
         handshake_continue/2, handshake_continue/3, handshake_cancel/1, connect/3, connect/4,
         recv/3, recv_proxy_header/2, send/2, sendfile/2, sendfile/4, sendfile/5, setopts/2,
         getopts/2, getstat/1, getstat/2, controlling_process/2, peername/1, sockname/1,
         shutdown/2, close/1, cleanup/1, format_error/1]).

-define(KEY, {?MODULE, ctx}).
-define(CERT_KEY, {?MODULE, peer_cert}).
-define(KERNEL_KEY, {?MODULE, kernel_ok}).

%% @doc Install (or replace) the node's kTLS server context, owned by Owner
%% (the listener). A replacement applies to handshakes that start after it.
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

%% @doc Whether a kTLS listener can complete a handshake now: the NIF is
%% loaded (a hot load of yuzu_gw_ktls_nif leaves it unloaded) and a live
%% listener owns a context (an orphaned ranch listener whose owner died has
%% none, and refuses every connection with no_ktls_context). The readiness
%% probe (yuzu_gw_health) reads it for a listener configured `ktls => true'.
-spec ready() -> boolean().
ready() ->
    yuzu_gw_ktls_nif:loaded() =:= true andalso
        kernel_ok() andalso
        case owner() of
            Pid when is_pid(Pid) -> erlang:is_process_alive(Pid);
            undefined -> false
        end.

%% @doc Record whether the kernel still takes TCP_ULP "tls" (the listener
%% re-runs yuzu_gw_ktls:probe_kernel/0 every reload tick, so a `tls' module
%% unloaded after boot turns readiness red within a minute). Written only on a
%% change: a persistent_term write is a global GC.
-spec kernel_ok() -> boolean().
kernel_ok() -> persistent_term:get(?KERNEL_KEY, true).

-spec set_kernel_ok(boolean()) -> ok.
set_kernel_ok(Ok) when is_boolean(Ok) ->
    case persistent_term:get(?KERNEL_KEY, true) of
        Ok -> ok;
        _ -> persistent_term:put(?KERNEL_KEY, Ok)
    end.

%% @doc The client certificate (DER) the kTLS handshake of THIS process's
%% connection witnessed, or `undefined' (none requested, none presented, or
%% this is not a kTLS connection process).
-spec peer_cert() -> binary() | undefined.
peer_cert() ->
    case get(?CERT_KEY) of
        Der when is_binary(Der) -> Der;
        _ -> undefined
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
            %% a hot load of yuzu_gw_ktls_nif leaves its functions unloaded
            %% (no upgrade callback): refuse the connection quietly instead of
            %% crashing every connection process (/readyz reports it)
            case try yuzu_gw_ktls:handshake(CSocket, Ctx, Timeout)
                 catch error:nif_not_loaded -> {error, ktls_nif_not_loaded}
                 end of
                {ok, undefined} ->
                    {ok, CSocket};
                {ok, Der} when is_binary(Der) ->
                    _ = put(?CERT_KEY, Der),
                    {ok, CSocket};
                {error, _} = E ->
                    E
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
