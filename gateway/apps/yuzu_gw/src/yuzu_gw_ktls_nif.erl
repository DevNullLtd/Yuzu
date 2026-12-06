%%%-------------------------------------------------------------------
%%% @doc The kTLS handshake NIF (c_src/yuzu_gw_ktls_nif.c), spike 2026-10-28.
%%% The shared object is loaded from the application's priv directory when the
%%% module is loaded. A missing or unloadable object does NOT stop the module
%%% (or the release) from loading: every function then raises
%%% `nif_not_loaded', loaded/0 says false, and a listener configured for kTLS
%%% refuses to start (yuzu_gw_ktls:new_ctx/1).
%%%
%%% Secrets never become Erlang terms: step/2 returns only bytes to send and,
%%% when the handshake is done, the version, cipher and ALPN protocol; install/3
%%% programs the kernel from keys held in the NIF resource.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_ktls_nif).
-export([loaded/0, ctx_new/4, conn_new/1, step/2, install/3, wipe/1]).
-on_load(init/0).

-nifs([ctx_new/4, conn_new/1, step/2, install/3, wipe/1]).

-export_type([ctx/0, conn/0]).
-type ctx() :: reference().
-type conn() :: reference().

init() ->
    Dir = case code:priv_dir(yuzu_gw) of
              {error, bad_name} -> filename:join(filename:dirname(filename:dirname(code:which(?MODULE))), "priv");
              D -> D
          end,
    case erlang:load_nif(filename:join(Dir, "yuzu_gw_ktls_nif"), 0) of
        ok -> persistent_term:put({?MODULE, loaded}, true);
        {error, {_, Text}} -> persistent_term:put({?MODULE, loaded}, {false, Text})
    end,
    ok.

%% @doc true, or {false, Why} when the shared object did not load.
-spec loaded() -> true | {false, string()}.
loaded() ->
    persistent_term:get({?MODULE, loaded}, {false, "not loaded"}).

-spec ctx_new(iodata(), iodata(), iodata(), 12 | 13) -> {ok, ctx()} | {error, binary()}.
ctx_new(_CertFile, _KeyFile, _Ciphers12, _Version) -> erlang:nif_error(nif_not_loaded).

-spec conn_new(ctx()) -> {ok, conn()} | {error, binary()}.
conn_new(_Ctx) -> erlang:nif_error(nif_not_loaded).

-spec step(conn(), binary()) ->
          {continue, binary()} | {tx_ready, binary()} | {done, binary(), map()} |
          {error, binary(), Alert :: binary()}.
step(_Conn, _Record) -> erlang:nif_error(nif_not_loaded).

-spec install(conn(), integer(), ulp | rx | tx) -> ok | {error, integer() | binary()}.
install(_Conn, _Fd, _Which) -> erlang:nif_error(nif_not_loaded).

-spec wipe(conn()) -> ok.
wipe(_Conn) -> erlang:nif_error(nif_not_loaded).
