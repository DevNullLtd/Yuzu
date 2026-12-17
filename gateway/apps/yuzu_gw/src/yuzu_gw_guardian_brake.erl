%%%-------------------------------------------------------------------
%%% @doc The brake on INVALID_ARGUMENT (the owner's ruling of 2026-12-17), as a pure value.
%%%
%%% INVALID_ARGUMENT is the server saying one report can never be stored, and that report is
%%% lost{rejected}. A server that says it of most agents is wrong, not they, and must not retire a
%%% fleet's reports one at a time. THE RULE, one symmetric sliding window with no latch: each agent
%%% keeps only its LATEST Guardian forward answer (`rejected' for INVALID_ARGUMENT, `delivered'),
%%% and the brake is ON exactly when, over the agents that answered within the window
%%% (`invalid_burst_ms'), the rejecting agents are at least `invalid_burst_agents' AND at least
%%% `invalid_burst_fraction' of all that answered. It is evaluated from the entries at every answer
%%% and at every tick (active/2), never remembered: an agent that delivers stops counting as
%%% rejecting, a few hostile agents among many healthy ones never reach the fraction, and once the
%%% healthy deliver they cannot hold it; a server that rejects most agents keeps it ON for as long as
%%% it does, and it goes OFF when they deliver or fall silent for a window.
%%%
%%% While it is ON an INVALID_ARGUMENT report is `server_rejecting' (returned, the agent owed), but
%%% an agent's reports are returned at most `invalid_returns_per_agent' times in a row (its count
%%% rides on its entry, and a delivery resets it); the next is `rejected' (lost), so no loop can last
%%% beyond that, hostile or not.
%%%
%%% The entries are two generations of half a window each: an entry lives for between half a window
%%% and one window, never more, and a generation rotates when it is half a window old, so an answer
%%% is a map write and the counts are kept, never recounted. The map holds at most
%%% `invalid_tracked_max' agents (one more at the instant of an insert): past it the oldest
%%% generation is dropped. A flood of identities can push healthy agents out of the window early,
%%% which only makes the fraction easier for the flood to reach: bounded memory is the price. It is
%%% memory only; a restart forgets it.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_guardian_brake).

-export([new/0, answer_invalid/3, answer_delivered/3, active/2, tracked/1]).
-export_type([mem/0]).

-type answer() :: delivered | {rejected, Returns :: non_neg_integer()}.
-type mem() :: #{gen := undefined | integer(),   %% when the current generation began
                 cur := #{term() => answer()},
                 prev := #{term() => answer()},  %% disjoint from `cur'
                 rc := non_neg_integer(),        %% rejecting agents in `cur'
                 rp := non_neg_integer()}.       %% rejecting agents in `prev'

-spec new() -> mem().
new() ->
    #{gen => undefined, cur => #{}, prev => #{}, rc => 0, rp => 0}.

%% @doc Whether the brake is ON at Now (monotonic ms): the replay gate is a probe while it is.
-spec active(integer(), mem()) -> boolean().
active(Now, Mem) ->
    on(rotate(Now, Mem)).

%% @doc How many agents the brake holds an answer of.
-spec tracked(mem()) -> non_neg_integer().
tracked(#{cur := Cur, prev := Prev}) ->
    map_size(Cur) + map_size(Prev).

%% @doc AgentId's forward was answered INVALID_ARGUMENT at Now: the report is `rejected' (lost) or
%% `server_rejecting' (returned and its agent owed).
-spec answer_invalid(term(), integer(), mem()) -> {rejected | server_rejecting, mem()}.
answer_invalid(AgentId, Now, Mem0) ->
    Mem = rotate(Now, Mem0),
    Returns = case find(AgentId, Mem) of
                  {ok, {rejected, N}} -> N;
                  _                   -> 0
              end,
    Mem1 = put(AgentId, {rejected, Returns}, Mem),
    Cap = yuzu_gw_guardian_constants:invalid_returns_per_agent(),
    case on(Mem1) andalso Returns < Cap of
        true  -> {server_rejecting, put(AgentId, {rejected, Returns + 1}, Mem1)};
        false -> {rejected, Mem1}
    end.

%% @doc AgentId's forward was delivered at Now: it is no longer a rejecting agent.
-spec answer_delivered(term(), integer(), mem()) -> mem().
answer_delivered(AgentId, Now, Mem) ->
    put(AgentId, delivered, rotate(Now, Mem)).

%% ON: the rejecting agents are the minimum and the fraction of those that answered.
on(#{rc := Rc, rp := Rp} = Mem) ->
    R = Rc + Rp,
    {Num, Den} = yuzu_gw_guardian_constants:invalid_burst_fraction(),
    R >= yuzu_gw_guardian_constants:invalid_burst_agents() andalso R * Den >= tracked(Mem) * Num.

find(AgentId, #{cur := Cur, prev := Prev}) ->
    case maps:find(AgentId, Cur) of
        {ok, _} = Found -> Found;
        error           -> maps:find(AgentId, Prev)
    end.

%% The latest answer of AgentId, in the current generation; the counts follow.
put(AgentId, Answer, Mem0) ->
    Mem1 = take(AgentId, make_room(AgentId, Mem0)),
    #{cur := Cur, rc := Rc} = Mem1,
    Mem1#{cur := Cur#{AgentId => Answer}, rc := Rc + rejecting(Answer)}.

%% Remove AgentId from both generations; the counts follow.
take(AgentId, #{cur := Cur, prev := Prev, rc := Rc, rp := Rp} = Mem) ->
    case maps:take(AgentId, Cur) of
        {Old, Cur1} ->
            Mem#{cur := Cur1, rc := Rc - rejecting(Old)};
        error ->
            case maps:take(AgentId, Prev) of
                {Old, Prev1} -> Mem#{prev := Prev1, rp := Rp - rejecting(Old)};
                error        -> Mem
            end
    end.

rejecting({rejected, _}) -> 1;
rejecting(_)             -> 0.

%% At the cap, a NEW agent drops the oldest generation (and the current one moves back if that was
%% not enough), so the map stays bounded.
make_room(AgentId, Mem) ->
    Max = yuzu_gw_guardian_constants:invalid_tracked_max(),
    case tracked(Mem) >= Max andalso find(AgentId, Mem) =:= error of
        false -> Mem;
        true  ->
            Mem1 = Mem#{prev := #{}, rp := 0},
            case tracked(Mem1) >= Max of
                true  -> shift(Mem1);
                false -> Mem1
            end
    end.

%% A generation that is half a window old moves to the previous one, on a fixed grid of half windows
%% (a rotation seen late still moves the boundary by exactly half a window, so an entry is never
%% older than a window); with nothing rotated for a whole window nothing is left.
rotate(Now, #{gen := undefined} = Mem) ->
    Mem#{gen := Now};
rotate(Now, #{gen := Gen} = Mem) ->
    Half = yuzu_gw_guardian_constants:invalid_burst_ms() div 2,
    if
        Now - Gen >= 2 * Half -> Mem#{gen := Now, cur := #{}, prev := #{}, rc := 0, rp := 0};
        Now - Gen >= Half     -> shift(Mem#{gen := Gen + Half});
        true                  -> Mem
    end.

shift(#{cur := Cur, rc := Rc} = Mem) ->
    Mem#{cur := #{}, prev := Cur, rc := 0, rp := Rc}.
