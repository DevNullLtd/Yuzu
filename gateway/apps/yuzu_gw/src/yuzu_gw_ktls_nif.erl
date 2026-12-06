%%%-------------------------------------------------------------------
%%% @doc The kTLS handshake NIF (c_src/yuzu_gw_ktls_nif.c), the agent listener's
%%% `tls => #{ktls => true}'.
%%%
%%% The shared object is built only on Linux with OpenSSL 3 headers present
%%% (c_src/build_ktls_nif.sh, the "-linux-" hook in apps/yuzu_gw/rebar.config).
%%% It is loaded from the application's priv directory when this module is
%%% loaded. A missing or unloadable object does NOT stop the module (or, in an
%%% embedded release, the boot): init/0 always returns `ok', loaded/0 then says
%%% `{false, Why}', every NIF function raises `nif_not_loaded', and a listener
%%% configured for kTLS refuses to start (yuzu_gw_ktls:new_ctx/1). It never
%%% falls back to OTP ssl.
%%%
%%% Secrets never become Erlang terms: step/2 returns only bytes to send and,
%%% when the handshake is done, the version, cipher, ALPN protocol and the
%%% client's leaf certificate (public); install/3 programs the kernel from keys
%%% held in the NIF resource.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_ktls_nif).
-export([loaded/0, ctx_new/6, conn_new/1, step/2, install/3, wipe/1, probe_ulp/1]).
-on_load(init/0).

-nifs([ctx_new/6, conn_new/1, step/2, install/3, wipe/1, probe_ulp/1]).

-export_type([ctx/0, conn/0, done_info/0]).
-type ctx() :: reference().
-type conn() :: reference().
-type done_info() :: #{version := binary(), cipher := binary(), alpn := binary(),
                       peer_cert := binary() | undefined}.

-define(KEY, {?MODULE, loaded}).

-spec init() -> ok.
init() ->
    Result = case erlang:load_nif(filename:join(priv_dir(), "yuzu_gw_ktls_nif"), 0) of
                 ok -> true;
                 {error, {_Reason, Text}} -> {false, Text}
             end,
    persistent_term:put(?KEY, Result),
    ok.

%% @doc `true', or `{false, Why}' when the shared object did not load.
-spec loaded() -> true | {false, string()}.
loaded() ->
    persistent_term:get(?KEY, {false, "not loaded"}).

%% @doc A server context: certificate chain and key files, the TLS 1.2 suites
%% (OpenSSL names joined by `:'), the version (12 or 13), the CA file whose
%% names a CertificateRequest carries, and whether to request (and witness) a
%% client certificate. The CA file is read only when the last argument is true.
-spec ctx_new(iodata(), iodata(), iodata(), 12 | 13, iodata(), boolean()) ->
          {ok, ctx()} | {error, binary()}.
ctx_new(_CertFile, _KeyFile, _Ciphers12, _Version, _CaCertFile, _Witness) ->
    erlang:nif_error(nif_not_loaded).

-spec conn_new(ctx()) -> {ok, conn()} | {error, binary()}.
conn_new(_Ctx) -> erlang:nif_error(nif_not_loaded).

-spec step(conn(), binary()) ->
          {continue, binary()} | {tx_ready, binary()} | {done, binary(), done_info()} |
          {error, binary(), Alert :: binary()}.
step(_Conn, _Record) -> erlang:nif_error(nif_not_loaded).

-spec install(conn(), integer(), ulp | rx | tx) -> ok | {error, integer() | binary()}.
install(_Conn, _Fd, _Which) -> erlang:nif_error(nif_not_loaded).

-spec wipe(conn()) -> ok.
wipe(_Conn) -> erlang:nif_error(nif_not_loaded).

%% @doc Does the kernel take TCP_ULP "tls" on this ESTABLISHED socket's fd?
-spec probe_ulp(integer()) -> ok | {error, integer()}.
probe_ulp(_Fd) -> erlang:nif_error(nif_not_loaded).

priv_dir() ->
    case code:priv_dir(yuzu_gw) of
        {error, bad_name} ->
            %% Not loaded as part of the yuzu_gw application (an ad hoc
            %% `erl -pa ebin'): the priv/ next to this module's ebin/.
            case code:which(?MODULE) of
                Beam when is_list(Beam) ->
                    filename:join(filename:dirname(filename:dirname(Beam)), "priv");
                _ ->
                    "priv"
            end;
        Dir ->
            Dir
    end.
