%%%-------------------------------------------------------------------
%%% @doc The brake on INVALID_ARGUMENT (the owner's ruling of 2026-12-17), as a pure value.
%%%
%%% INVALID_ARGUMENT is the server saying one report can never be stored, and that report is
%%% lost{rejected}. A server that says it of most agents is wrong, not they, and must not retire a
%%% fleet's reports one at a time. The brake reads that from the answers, with every time an
%%% argument so a test needs no clock:
%%%
%%% <ul>
%%% <li>TRIP: at least `invalid_burst_agents' DISTINCT agents answered INVALID_ARGUMENT AND they are
%%%   at least `invalid_burst_fraction' of the distinct agents whose forwards got an answer (a
%%%   delivery or an INVALID_ARGUMENT) in the same window. A few agents with bad reports among many
%%%   that deliver never trip it, so a handful of hostile identities cannot close the replay gate
%%%   for the node; a server that rejects most agents does.</li>
%%% <li>HOLD: once tripped, every INVALID_ARGUMENT is `server_rejecting' (returned, the agent owed)
%%%   until released, but one agent's reports are returned at most `invalid_returns_per_agent'
%%%   times; the next is `rejected' (lost), so a report the server keeps rejecting cannot be
%%%   returned and replayed for ever.</li>
%%% <li>RELEASE: only by the agents that were rejecting. An agent that delivers while it holds, and
%%%   was one of the rejecting, has recovered (and is then `spent' for the window: its later
%%%   INVALID_ARGUMENT answers neither count nor refresh the entry, so it can count again once the
%%%   entry has aged out). A delivery by any other agent changes nothing. It releases when the
%%%   recovered are at least `invalid_burst_agents' and at least `invalid_burst_fraction' of the
%%%   agents that were rejecting, mirroring the trip; or when no rejecting agent is left in the
%%%   window (all aged out), so a latch whose agents went quiet or were lost cannot stand for ever.
%%%   Agents still rejecting stay counted, so a server that still rejects trips it again at the
%%%   next answer.</li>
%%% </ul>
%%%
%%% The window is two generations of `invalid_burst_ms' each: an answer counts for between one and
%%% two windows and never for more. A generation rotates when it is a window old, so an answer is
%%% one map write and no pass over the others. An agent is in one generation only, so the counts
%%% are `map_size' sums. The memory is one entry per agent answered in the window (the connected
%%% fleet at most) plus the per-agent return counts, which stop at `invalid_tracked_max' agents.
%%% It is memory only: a restart forgets it, and an unreleased brake with it (the next burst trips
%%% it again).
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_guardian_brake).

-export([new/0, answer_invalid/3, answer_delivered/3, latched/1]).
-export_type([mem/0]).

-type gens() :: {Cur :: #{term() => true}, Prev :: #{term() => true}}.
-type mem() :: #{gen := undefined | integer(),   %% when the current generation began
                 act := gens(),                  %% agents whose forward got an answer
                 rej := gens(),                  %% agents answered INVALID_ARGUMENT
                 spent := gens(),                %% rejecting agents that have recovered (delivered) from a burst
                 rec := #{term() => true},       %% rejecting agents that have delivered since the trip
                 latched := boolean(),
                 ret := #{term() => pos_integer()}}.  %% server_rejecting returns, per agent

-spec new() -> mem().
new() ->
    #{gen => undefined, act => {#{}, #{}}, rej => {#{}, #{}}, spent => {#{}, #{}},
      rec => #{}, latched => false, ret => #{}}.

%% @doc Whether the brake holds: the replay gate is a probe while it does.
-spec latched(mem()) -> boolean().
latched(#{latched := Latched}) -> Latched.

%% @doc AgentId's forward was answered INVALID_ARGUMENT at Now (monotonic ms): the report is
%% `rejected' (lost) or `server_rejecting' (returned and its agent owed).
-spec answer_invalid(term(), integer(), mem()) -> {rejected | server_rejecting, mem()}.
answer_invalid(AgentId, Now, Mem0) ->
    #{act := Act, rej := Rej, spent := Spent, latched := WasLatched} = Mem = rotate(Now, Mem0),
    Act1 = put_gen(AgentId, Act),
    %% an agent that recovered from a burst is neither counted nor refreshed until it ages out
    Rej1 = case in_gens(AgentId, Spent) of
               true  -> Rej;
               false -> put_gen(AgentId, Rej)
           end,
    Latched = WasLatched orelse trips(size_gens(Rej1), size_gens(Act1)),
    Mem1 = Mem#{act := Act1, rej := Rej1, latched := Latched},
    case {WasLatched, Latched} of
        {false, false} -> {rejected, Mem1};
        {false, true}  -> returned(AgentId, Mem1#{rec := #{}});
        {true, true}   -> returned(AgentId, Mem1)
    end.

%% @doc AgentId's forward was delivered at Now. It only matters while the brake holds, and then
%% only when AgentId was one of the rejecting agents: it has recovered.
-spec answer_delivered(term(), integer(), mem()) -> mem().
answer_delivered(AgentId, Now, Mem0) ->
    #{act := Act} = Mem = rotate(Now, Mem0),
    Mem1 = Mem#{act := put_gen(AgentId, Act)},
    maybe_release(recover(AgentId, Mem1)).

recover(AgentId, #{latched := true, rej := Rej, spent := Spent, rec := Rec, ret := Ret} = Mem) ->
    case in_gens(AgentId, Rej) of
        true  -> Mem#{rej := drop_gen(AgentId, Rej), spent := put_gen(AgentId, Spent),
                      rec := Rec#{AgentId => true}, ret := maps:remove(AgentId, Ret)};
        false -> Mem
    end;
recover(_AgentId, Mem) ->
    Mem.

%% Released: the recovered are enough of the rejecting, or none is left in the window.
maybe_release(#{latched := true, rej := Rej, rec := Rec} = Mem) ->
    Recovered = map_size(Rec),
    Rejecting = size_gens(Rej),
    case Rejecting =:= 0 orelse trips(Recovered, Recovered + Rejecting) of
        true  -> Mem#{latched := false, ret := #{}, rec := #{}};
        false -> Mem
    end;
maybe_release(Mem) ->
    Mem.

returned(AgentId, #{ret := Ret} = Mem) ->
    Cap = yuzu_gw_guardian_constants:invalid_returns_per_agent(),
    Max = yuzu_gw_guardian_constants:invalid_tracked_max(),
    case maps:find(AgentId, Ret) of
        {ok, N} when N >= Cap -> {rejected, Mem};
        {ok, N}               -> {server_rejecting, Mem#{ret := Ret#{AgentId := N + 1}}};
        error when map_size(Ret) >= Max -> {rejected, Mem};
        error                 -> {server_rejecting, Mem#{ret := Ret#{AgentId => 1}}}
    end.

%% R distinct agents rejecting of A answered: at least the minimum and at least the fraction.
trips(R, A) ->
    {Num, Den} = yuzu_gw_guardian_constants:invalid_burst_fraction(),
    R >= yuzu_gw_guardian_constants:invalid_burst_agents() andalso R * Den >= A * Num.

%% A generation older than a window moves to the previous one; older than two windows is forgotten.
rotate(Now, #{gen := undefined} = Mem) ->
    Mem#{gen := Now};
rotate(Now, #{gen := Gen} = Mem) ->
    Window = yuzu_gw_guardian_constants:invalid_burst_ms(),
    if
        Now - Gen >= 2 * Window -> Mem#{gen := Now, act := {#{}, #{}}, rej := {#{}, #{}},
                                        spent := {#{}, #{}}};
        Now - Gen >= Window     -> shift(Mem#{gen := Now});
        true                    -> Mem
    end.

shift(#{act := {AC, _}, rej := {RC, _}, spent := {SC, _}} = Mem) ->
    Mem#{act := {#{}, AC}, rej := {#{}, RC}, spent := {#{}, SC}}.

drop_gen(AgentId, {Cur, Prev}) -> {maps:remove(AgentId, Cur), maps:remove(AgentId, Prev)}.

put_gen(AgentId, {Cur, Prev}) -> {Cur#{AgentId => true}, maps:remove(AgentId, Prev)}.

in_gens(AgentId, {Cur, Prev}) -> maps:is_key(AgentId, Cur) orelse maps:is_key(AgentId, Prev).

size_gens({Cur, Prev}) -> map_size(Cur) + map_size(Prev).
