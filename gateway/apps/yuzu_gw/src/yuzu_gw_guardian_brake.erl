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
%%% <li>RELEASE: any delivered Guardian forward. The agents that tripped it stay known: they are
%%%   not new agents when they answer again, so it trips once more only for new ones.</li>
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
                 spent := gens(),                %% agents that were in a burst already released
                 latched := boolean(),
                 ret := #{term() => pos_integer()}}.  %% server_rejecting returns, per agent

-spec new() -> mem().
new() ->
    #{gen => undefined, act => {#{}, #{}}, rej => {#{}, #{}}, spent => {#{}, #{}},
      latched => false, ret => #{}}.

%% @doc Whether the brake holds: the replay gate is a probe while it does.
-spec latched(mem()) -> boolean().
latched(#{latched := Latched}) -> Latched.

%% @doc AgentId's forward was answered INVALID_ARGUMENT at Now (monotonic ms): the report is
%% `rejected' (lost) or `server_rejecting' (returned and its agent owed).
-spec answer_invalid(term(), integer(), mem()) -> {rejected | server_rejecting, mem()}.
answer_invalid(AgentId, Now, Mem0) ->
    #{act := Act, rej := Rej, spent := Spent, latched := WasLatched} = Mem = rotate(Now, Mem0),
    Act1 = put_gen(AgentId, Act),
    %% an agent of a burst that was released is not a new one
    {Rej1, Spent1} = case in_gens(AgentId, Spent) of
                         true  -> {Rej, put_gen(AgentId, Spent)};
                         false -> {put_gen(AgentId, Rej), Spent}
                     end,
    Latched = WasLatched orelse trips(size_gens(Rej1), size_gens(Act1)),
    Mem1 = Mem#{act := Act1, rej := Rej1, spent := Spent1, latched := Latched},
    case Latched of
        false -> {rejected, Mem1};
        true  -> returned(AgentId, Mem1)
    end.

%% @doc AgentId's forward was delivered at Now: any delivery releases the brake.
-spec answer_delivered(term(), integer(), mem()) -> mem().
answer_delivered(AgentId, Now, Mem0) ->
    #{act := Act, latched := Latched} = Mem = rotate(Now, Mem0),
    Mem1 = Mem#{act := put_gen(AgentId, Act)},
    case Latched of
        true  -> release(Mem1);
        false -> Mem1
    end.

%% The agents that tripped it become `spent' (a pass over them, once per release), and the counts
%% start again.
release(#{rej := {RC, RP}, spent := {SC, SP}} = Mem) ->
    Moved = maps:merge(RC, RP),
    Mem#{rej := {#{}, #{}},
         spent := {maps:merge(SC, Moved), maps:without(maps:keys(Moved), SP)},
         latched := false, ret := #{}}.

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

put_gen(AgentId, {Cur, Prev}) -> {Cur#{AgentId => true}, maps:remove(AgentId, Prev)}.

in_gens(AgentId, {Cur, Prev}) -> maps:is_key(AgentId, Cur) orelse maps:is_key(AgentId, Prev).

size_gens({Cur, Prev}) -> map_size(Cur) + map_size(Prev).
