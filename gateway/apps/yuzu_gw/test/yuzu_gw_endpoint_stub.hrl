%%% The GatewayUpstream stub shared by yuzu_gw_endpoint_stub_a and
%%% yuzu_gw_endpoint_stub_b (#5648): two modules, so two listeners of one test can
%%% behave differently (a service is a module, and a handler cannot tell which
%%% listener it serves). Each module defines ?ID before including this file.
%%%
%%% The behaviour of one endpoint, set by the test in the public table ?TAB:
%%%   ok    answer every call
%%%   hang  accept the call and never answer it (a hung server: its connection
%%%         stays up, the call ends only when the client gives up)
%%% It counts the calls it has taken per RPC and the calls in flight, so a test can
%%% assert exactly which endpoint a call reached.

-define(TAB, yuzu_gw_endpoint_stub).
-define(SVC, 'yuzu.gateway.v1.GatewayUpstream').

-export([proxy_register/2, batch_heartbeat/2, proxy_inventory/2,
         notify_stream_status/2, forward_guardian_message/2]).

proxy_register(Ctx, _Req) ->
    serve(register, Ctx, #{session_id => <<"s-stub">>, accepted => true}).

batch_heartbeat(Ctx, _Req) ->
    serve(heartbeat, Ctx, #{}).

proxy_inventory(Ctx, _Req) ->
    serve(inventory, Ctx, #{}).

notify_stream_status(Ctx, _Req) ->
    serve(notify, Ctx, #{acknowledged => true}).

forward_guardian_message(Ctx, _Req) ->
    serve(guardian, Ctx, #{}).

serve(Rpc, Ctx, Answer) ->
    bump({?ID, calls}),
    bump({?ID, Rpc}),
    InFlight = bump({?ID, inflight}),
    peak({?ID, peak}, InFlight),
    try
        case ets:lookup(?TAB, {?ID, mode}) of
            [{_, hang}] -> receive never -> ok end;
            _           -> ok
        end,
        {ok, Answer, Ctx}
    after
        ets:update_counter(?TAB, {?ID, inflight}, -1)
    end.

bump(Key) ->
    ets:update_counter(?TAB, Key, 1, {Key, 0}).

peak(Key, Value) ->
    case ets:lookup(?TAB, Key) of
        [{_, Old}] when Old >= Value -> ok;
        _ -> ets:insert(?TAB, {Key, Value})
    end.
