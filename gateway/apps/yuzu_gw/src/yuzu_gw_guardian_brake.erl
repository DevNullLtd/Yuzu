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
%%% THE CAP, per REPORT: while it is ON an INVALID_ARGUMENT report is `server_rejecting' (returned,
%%% its agent owed), but one report (the agent and a fingerprint of its frame, which the agent's
%%% replay sends again unchanged) is returned at most `invalid_returns_per_report' times; the next is
%%% `rejected' (lost). The count lives apart from the window, so no answer of any agent resets it: only
%%% that report being delivered (or `invalid_return_memory_ms' without it) does, so alternating
%%% deliveries and rejections cannot loop one report. The report counts are held for at most
%%% `invalid_returns_tracked_factor' times `Max' reports (the keys are reports, not agents). When that
%%% map is FULL a report with no count of its own is still returned, as long as its AGENT is below its
%%% own cap (below): the loop it could make is bounded by the agent's count, so a full map is never a
%%% reason to lose a report, and it loses only the per-report cap of the reports it could not hold.
%%% A report with no fingerprint (its entry was gone) cannot be counted at all and is lost.
%%%
%%% THE CAP, per AGENT: the frame is the agent's own bytes, so an agent that varies them on each replay
%%% gets a fresh report key every time and the per-report cap alone is no bound. While ON one agent
%%% is therefore returned at most `invalid_returns_per_agent' times in all, whatever its frames; the
%%% next is `rejected' (lost). Its count lives apart from both the window and the report counts and
%%% is kept for `invalid_return_memory_ms' (two generations of half of it, like the report counts), so
%%% a delivery of any report, the agent's or another's, resets nothing: only time ages it out, and an
%%% agent that keeps being returned keeps its count (it is rewritten into the newer generation) until
%%% it stops. It is bounded in agents: at `Max' agents, a NEW agent is lost rather than returned
%%% with no count at all (that is the one loop nothing else bounds), and one already counted goes on. A count is never evicted (that would hand the
%%% agent that flooded the map a fresh allowance).
%%%
%%% THE WINDOW'S MEMORY: answers are two generations of half a window on a fixed grid, an answer is
%%% counted for between half a window and a window and never longer. Rejecting and delivering agents
%%% are kept apart. The window holds at most `Max' agents (default `invalid_tracked_max'). When it is
%%% full a NEW agent's answer evicts only an entry of its OWN kind, the older generation first
%%% (within a generation one, whichever the map yields first): a rejected answer a rejected entry, a
%%% delivered answer a delivered one. Evicting the other kind would let a flood of new identities
%%% move the rule: delivered ones evicting rejected entries would turn a real fault's brake OFF,
%%% rejected ones evicting delivered entries would lower the denominator and turn it ON. With no
%%% entry of its own kind to evict the answer is not recorded and is counted in unrecorded/1, by
%%% kind. An agent already held is updated in place, as ever (an agent changing its own answer is no
%%% flood). It is memory only; a restart forgets it.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_guardian_brake).

-export([new/0, new/1, answer_invalid/4, answer_delivered/4, active/2, tracked/1, unrecorded/1,
         report_fingerprint/1, returns_tracked/1, agent_returns_tracked/1]).
-export_type([mem/0]).

-type gens() :: {Cur :: #{term() => term()}, Prev :: #{term() => term()}}.
-type mem() :: #{max := pos_integer(),
                 gen := undefined | integer(),   %% when the current generation began
                 rej := gens(),                  %% agents whose latest answer is INVALID_ARGUMENT
                 del := gens(),                  %% agents whose latest answer is a delivery
                 rgen := undefined | integer(),  %% the same for the per-report returns
                 rets := gens(),                 %% {Agent, Fingerprint} => returns so far
                 acnt := gens(),                 %% Agent => returns so far, of any of its reports
                 unrec := #{rejected := non_neg_integer(), delivered := non_neg_integer()}}.

-spec new() -> mem().
new() -> new(yuzu_gw_guardian_constants:invalid_tracked_max()).

%% @doc A brake that holds at most Max agents' answers and return counts, and at most
%% `invalid_returns_tracked_factor' times as many reports' return counts.
-spec new(pos_integer()) -> mem().
new(Max) ->
    #{max => Max, gen => undefined, rej => {#{}, #{}}, del => {#{}, #{}},
      rgen => undefined, rets => {#{}, #{}}, acnt => {#{}, #{}}, unrec => #{rejected => 0, delivered => 0}}.

%% @doc The fingerprint of a report's frame: what a replay sends again unchanged.
-spec report_fingerprint(term()) -> non_neg_integer().
report_fingerprint(Frame) -> erlang:phash2(Frame, 4294967296).

%% @doc Whether the brake is ON at Now (monotonic ms): the replay gate is a probe while it is.
-spec active(integer(), mem()) -> boolean().
active(Now, Mem) ->
    on(rotate(Now, Mem)).

%% @doc How many agents the window holds an answer of.
-spec tracked(mem()) -> non_neg_integer().
tracked(#{rej := Rej, del := Del}) ->
    size_gens(Rej) + size_gens(Del).

%% @doc How many reports have a return count.
-spec returns_tracked(mem()) -> non_neg_integer().
returns_tracked(#{rets := Rets}) ->
    size_gens(Rets).

%% @doc How many agents have a return count.
-spec agent_returns_tracked(mem()) -> non_neg_integer().
agent_returns_tracked(#{acnt := Acnt}) ->
    size_gens(Acnt).

%% @doc The answers that could not be recorded because the window was full and held no entry of
%% their own kind to evict, by the kind of answer.
-spec unrecorded(mem()) -> #{rejected := non_neg_integer(), delivered := non_neg_integer()}.
unrecorded(#{unrec := Unrec}) -> Unrec.

%% @doc AgentId's forward of the report with fingerprint Fp was answered INVALID_ARGUMENT at Now:
%% the report is `rejected' (lost) or `server_rejecting' (returned and its agent owed).
-spec answer_invalid(term(), non_neg_integer() | undefined, integer(), mem()) ->
          {rejected | server_rejecting, mem()}.
answer_invalid(AgentId, Fp, Now, Mem0) ->
    Mem1 = record(AgentId, rejected, rotate(Now, Mem0)),
    case on(Mem1) of
        false -> {rejected, Mem1};
        true  -> return_report({AgentId, Fp}, Now, Mem1)
    end.

%% @doc AgentId's forward of the report with fingerprint Fp was delivered at Now: the agent is no
%% longer a rejecting one, and that report's return count is done with.
-spec answer_delivered(term(), non_neg_integer() | undefined, integer(), mem()) -> mem().
answer_delivered(AgentId, Fp, Now, Mem0) ->
    forget_report({AgentId, Fp}, record(AgentId, delivered, rotate(Now, Mem0))).

%% ON: the rejecting agents are the minimum and the fraction of those that answered.
on(#{rej := Rej} = Mem) ->
    R = size_gens(Rej),
    {Num, Den} = yuzu_gw_guardian_constants:invalid_burst_fraction(),
    R >= yuzu_gw_guardian_constants:invalid_burst_agents() andalso R * Den >= tracked(Mem) * Num.

%%--------------------------------------------------------------------
%% The window
%%--------------------------------------------------------------------

%% The latest answer of AgentId; the other kind's entry is removed. A NEW agent in a full window
%% evicts an entry of its OWN kind (the oldest first), or is not recorded: an answer of one kind
%% never removes evidence of the other, so no flood of new identities can move the rule either way.
record(AgentId, Kind, #{rej := Rej, del := Del, max := Max, unrec := Unrec} = Mem) ->
    Known = in_gens(AgentId, Rej) orelse in_gens(AgentId, Del),
    case Known orelse tracked(Mem) < Max of
        true ->
            put_agent(AgentId, Kind, Mem);
        false ->
            case evict_oldest(Kind, Mem) of
                {ok, Mem1} -> put_agent(AgentId, Kind, Mem1);
                none       -> Mem#{unrec := Unrec#{Kind := maps:get(Kind, Unrec) + 1}}
            end
    end.

put_agent(AgentId, rejected, #{rej := Rej, del := Del} = Mem) ->
    Mem#{rej := add_gen(AgentId, Rej), del := drop_gen(AgentId, Del)};
put_agent(AgentId, delivered, #{rej := Rej, del := Del} = Mem) ->
    Mem#{rej := drop_gen(AgentId, Rej), del := add_gen(AgentId, Del)}.

%% One entry of the given kind, the older generation first.
evict_oldest(Kind, Mem) ->
    Field = field(Kind),
    {Cur, Prev} = maps:get(Field, Mem),
    case {first_key(Prev), first_key(Cur)} of
        {{ok, K}, _}         -> {ok, Mem#{Field := {Cur, maps:remove(K, Prev)}}};
        {none, {ok, K}}      -> {ok, Mem#{Field := {maps:remove(K, Cur), Prev}}};
        {none, none}         -> none
    end.

field(rejected)  -> rej;
field(delivered) -> del.

first_key(Map) ->
    case maps:next(maps:iterator(Map)) of
        {K, _V, _Next} -> {ok, K};
        none           -> none
    end.

%% A generation that is half a window old moves to the previous one, on a fixed grid of half windows
%% (a rotation seen late still moves the boundary by exactly half a window, so an entry is never
%% older than a window); with nothing rotated for a whole window nothing is left.
rotate(Now, #{gen := undefined} = Mem) ->
    rotate_rets(Now, Mem#{gen := Now});
rotate(Now, #{gen := Gen} = Mem) ->
    Half = yuzu_gw_guardian_constants:invalid_burst_ms() div 2,
    Mem1 = if
               Now - Gen >= 2 * Half -> Mem#{gen := Now, rej := {#{}, #{}}, del := {#{}, #{}}};
               Now - Gen >= Half     -> shift(Mem#{gen := Gen + Half});
               true                  -> Mem
           end,
    rotate_rets(Now, Mem1).

shift(#{rej := {RC, _}, del := {DC, _}} = Mem) ->
    Mem#{rej := {#{}, RC}, del := {#{}, DC}}.

%%--------------------------------------------------------------------
%% The returns of one report
%%--------------------------------------------------------------------

%% While ON: the agent's count is below its cap and can be recorded, and the report's count is below
%% its cap, it is returned; otherwise lost. A report with no count of its own is counted when the
%% report map has room, and returned uncounted when it does not (the agent's count bounds it
%% then); neither count is touched by a refusal.
return_report({_Agent, undefined}, _Now, Mem) ->
    {rejected, Mem};
return_report({Agent, _Fp} = Key, _Now, #{rets := Rets, acnt := Acnt, max := Max} = Mem) ->
    N = count_gen(Key, Rets),
    A = count_gen(Agent, Acnt),
    case N < yuzu_gw_guardian_constants:invalid_returns_per_report()
         andalso A < yuzu_gw_guardian_constants:invalid_returns_per_agent()
         andalso (A > 0 orelse size_gens(Acnt) < Max) of
        true ->
            Mem1 = Mem#{acnt := set_gen(Agent, A + 1, Acnt)},
            case N > 0 orelse size_gens(Rets) < Max * yuzu_gw_guardian_constants:invalid_returns_tracked_factor() of
                true  -> {server_rejecting, Mem1#{rets := set_gen(Key, N + 1, Rets)}};
                false -> {server_rejecting, Mem1}
            end;
        false ->
            {rejected, Mem}
    end.

count_gen(Key, Gens) ->
    case find_gen(Key, Gens) of
        {ok, N} -> N;
        error   -> 0
    end.

forget_report({_Agent, undefined}, Mem) ->
    Mem;
forget_report(Key, #{rets := Rets} = Mem) ->
    Mem#{rets := drop_gen(Key, Rets)}.

%% The return counts (per report and per agent) live for `invalid_return_memory_ms', in two
%% generations of half of it.
rotate_rets(Now, #{rgen := undefined} = Mem) ->
    Mem#{rgen := Now};
rotate_rets(Now, #{rgen := Gen, rets := {Cur, _}, acnt := {ACur, _}} = Mem) ->
    Half = yuzu_gw_guardian_constants:invalid_return_memory_ms() div 2,
    if
        Now - Gen >= 2 * Half -> Mem#{rgen := Now, rets := {#{}, #{}}, acnt := {#{}, #{}}};
        Now - Gen >= Half     -> Mem#{rgen := Gen + Half, rets := {#{}, Cur}, acnt := {#{}, ACur}};
        true                  -> Mem
    end.

%%--------------------------------------------------------------------
%% Two generations of a map; a key lives in one of them
%%--------------------------------------------------------------------

add_gen(Key, {Cur, Prev}) -> {Cur#{Key => true}, maps:remove(Key, Prev)}.

set_gen(Key, Value, {Cur, Prev}) -> {Cur#{Key => Value}, maps:remove(Key, Prev)}.

drop_gen(Key, {Cur, Prev}) -> {maps:remove(Key, Cur), maps:remove(Key, Prev)}.

in_gens(Key, {Cur, Prev}) -> maps:is_key(Key, Cur) orelse maps:is_key(Key, Prev).

find_gen(Key, {Cur, Prev}) ->
    case maps:find(Key, Cur) of
        {ok, _} = Found -> Found;
        error           -> maps:find(Key, Prev)
    end.

size_gens({Cur, Prev}) -> map_size(Cur) + map_size(Prev).
