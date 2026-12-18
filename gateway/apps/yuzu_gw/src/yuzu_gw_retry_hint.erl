%%%-------------------------------------------------------------------
%%% @doc The retry delay the gateway puts on a load-shedding refusal.
%%%
%%% A Register that the gateway refuses because it is shedding load is answered
%%% UNAVAILABLE with one extra trailer field, ?TRAILER, whose value is how long
%%% the agent should stay away, in decimal milliseconds. An agent that reads
%%% the field uses it as a floor under its own reconnect delay, with its own
%%% jitter (agents/core/include/yuzu/agent/reconnect_backoff.hpp, issue #10067);
%%% a daemon that does not know the field ignores it, so sending it changes
%%% nothing for that daemon. A
%%% refusal that waiting cannot cure (an invalid agent id, a full connection)
%%% must not tell the agent to come back later.
%%%
%%% In the gateway the field name is this module's ?TRAILER and nowhere else: the
%%% Register handler asks trailers/1 for the map, and tests ask trailer_name/0.
%%% The agent daemon has its own copy (kRetryAfterTrailer, reconnect_backoff.hpp);
%%% a test on each side pins the literal, so change both or neither.
%%%
%%% == The delay ==
%%%
%%% For the bound on owner starts in flight (backlog_delay_ms/2):
%%%
%%%   Base * Backlog div Bound, at least Base, at most ?MAX_MS
%%%
%%% Base is `register_retry_hint_ms' (default ?DEFAULT_MS, 0..?MAX_MS; 0 sends
%%% no field): the time the gateway is given to work off one bound's worth of
%%% starts. The starts in flight can pass the bound (a Subscribe is never
%%% refused for it, and every Register admitted below the bound brings one),
%%% and the time to work them off grows with their number, so the delay does
%%% too: at the bound it is Base, at twice the bound twice Base. An agent that
%%% returns after it finds the starts that were in flight when it was refused
%%% done, if the gateway starts sessions at Bound / Base a second or faster
%%% (800 a second with the defaults). No random part is added here: the agent
%%% daemon spreads its own return above the floor.
%%%
%%% For a Register refused because the queue to the server is too long
%%% (turn_trailers/1) the delay is the turn yuzu_gw_upstream_regulator gave it.
%%% For one refused because the server cannot be reached, or whose deadline
%%% passed in the queue (spread_trailers/0), there is no turn to give: a random
%%% delay from Base to 3 x Base, so that agents refused together do not return
%%% together. One refused because the gateway is stopping gets no delay: another
%%% gateway can take it at once. A Base of 0 sends neither.
%%%
%%% ?MAX_MS is the agent daemon's longest reconnect delay (300 s): a larger
%%% value would be clamped there, so none is ever sent.
%%%
%%% Not a process: no behaviour.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_retry_hint).

-export([trailer_name/0, trailers/1, backlog_delay_ms/2, turn_trailers/1, spread_trailers/0,
         base_ms/0, check_env/0]).

%% The gateway's own field, not the gRPC retry design's pushback field: a gRPC
%% client acts on that one itself wherever a retry policy is configured, and
%% this delay is for the agent daemon's reconnect loop, which has to read the
%% field itself (issue #10067). The name starts with `x-',
%% as every field a handler may attach must (yuzu_grpc_frame).
-define(TRAILER, <<"x-yuzu-retry-after-ms">>).
-define(DEFAULT_MS, 5000).
-define(MAX_MS, 300000).

%% @doc The name of the trailer field.
-spec trailer_name() -> binary().
trailer_name() ->
    ?TRAILER.

%% @doc The extra trailer fields of a refusal that asks the agent to stay away
%% for DelayMs: the one field, or none for a delay of 0 or less.
-spec trailers(integer()) -> #{binary() => binary()}.
trailers(DelayMs) when is_integer(DelayMs), DelayMs > 0 ->
    #{?TRAILER => integer_to_binary(min(DelayMs, ?MAX_MS))};
trailers(_) ->
    #{}.

%% @doc The delay for a refusal made with Backlog owner starts in flight
%% against a bound of Bound (see the module doc). 0 when no hint is to be sent.
-spec backlog_delay_ms(non_neg_integer(), non_neg_integer()) -> 0..?MAX_MS.
backlog_delay_ms(Backlog, Bound) ->
    case base_ms() of
        0 ->
            0;
        Base when Bound > 0, Backlog > Bound ->
            min(?MAX_MS, Base * Backlog div Bound);
        Base ->
            Base
    end.

%% @doc The trailer for a Register that was given a turn DelayMs from now.
-spec turn_trailers(pos_integer()) -> #{binary() => binary()}.
turn_trailers(DelayMs) ->
    case base_ms() of
        0 -> #{};
        _ -> trailers(DelayMs)
    end.

%% @doc The trailer for a Register refused with no turn to give.
-spec spread_trailers() -> #{binary() => binary()}.
spread_trailers() ->
    case base_ms() of
        0    -> #{};
        Base -> trailers(Base + rand:uniform(2 * Base))
    end.

%% @doc `register_retry_hint_ms'. Read at every refusal, so a change on a
%% running gateway takes effect at once; an invalid value reads as the default
%% WITHOUT a log line (it would be one per refusal; check_env/0 logs it).
-spec base_ms() -> 0..?MAX_MS.
base_ms() ->
    case application:get_env(yuzu_gw, register_retry_hint_ms, ?DEFAULT_MS) of
        Ms when is_integer(Ms), Ms >= 0, Ms =< ?MAX_MS -> Ms;
        _                                             -> ?DEFAULT_MS
    end.

%% @doc Log, once, a `register_retry_hint_ms' that cannot be used. Called when
%% the gateway starts.
-spec check_env() -> ok.
check_env() ->
    _ = yuzu_gw_env:env_int(register_retry_hint_ms, ?DEFAULT_MS, 0, ?MAX_MS),
    ok.
