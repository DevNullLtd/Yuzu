%%%-------------------------------------------------------------------
%%% @doc The brake on INVALID_ARGUMENT (the owner's rulings of 2026-12-17 and 2026-12-19), as a pure
%%% value.
%%%
%%% INVALID_ARGUMENT is the server saying one report can never be stored, and that report is
%%% lost{rejected}. A server that says it of most agents is wrong, not they, and must not retire a
%%% fleet's reports one at a time.
%%%
%%% TURNING ON. Each agent keeps only its LATEST Guardian forward answer in a sliding window
%%% (`invalid_burst_ms'; `rejected' for INVALID_ARGUMENT, `delivered'), and at an INVALID_ARGUMENT
%%% answer the brake turns ON when, over the agents that answered within the window, the rejecting
%%% ones are at least `invalid_burst_agents' AND at least `invalid_burst_fraction' of all that
%%% answered. A few hostile agents among many healthy ones never reach the fraction.
%%%
%%% STAYING ON. Once ON the brake is a LATCH: it stays ON until the server has shown it accepts what
%%% it rejected, and not before, however quiet the window goes. The window is a rate detector and
%%% a returned report is replayed one agent per 30 s (the replay gate is a probe while ON), too few
%%% answers to keep three agents in a minute: a window-only brake switched itself off against a
%%% lasting fault and its reports spent their returns in the flaps. THE RELEASE, at a DELIVERY while ON,
%%% needs evidence of recovery from TWO DISTINCT agents within `invalid_release_vote_ms' (an agent
%%% decides what it sends and when, so one agent never releases the brake for the fleet; the first
%%% agent's evidence is a vote that the second agent's completes). The evidence is either:
%%%   1. a report the brake itself RETURNED is delivered (its key {agent, fingerprint} is in the
%%%      report map; a replay sends the frame again unchanged, and the fingerprint is a hash the
%%%      agent cannot make collide): the server accepts what it rejected, which no unrelated traffic
%%%      can fake, and it needs no replay clock. Or
%%%   2. the brake has been ON for at least `invalid_return_memory_ms' (an hour), fewer than
%%%      `invalid_burst_agents' agents have a return count (over the 30 to 60 minutes the counts are
%%%      kept, too few have been returned to be a crowd) and any report is delivered: nothing is
%%%      waiting for a verdict. This is what ends a brake whose server was fixed while no agent could
%%%      replay (no released agent keeps a copy yet) or whose returned reports were all given up. The
%%%      hour keeps it from firing at the start of a burst, when only the answer that turned it ON has
%%%      a count.
%%% A release clears the window's rejecting answers, so nothing older than the acceptance can turn it
%%% ON again: only an INVALID_ARGUMENT answered AFTER it, by enough agents, does. The residuals (the
%%% owner accepted the first; the others are stated in docs/user-manual/gateway.md): a hostile
%%% quarter of the answering agents can keep it ON, so replays stay paused for the gateway (a delay,
%%% not a loss: the per-agent cap still ends the loop); two agents that are hostile together can
%%% release it during a fault only with deliveries the server accepts, so a total fault (the server
%%% rejecting every report) cannot be released by them and a partial one can; a server that accepts a returned report only
%%% sometimes releases it by chance and loses the reports it rejects until three agents turn it ON
%%% again; a report returned while the report map was full has no key, so its acceptance releases only
%%% by rule 2.
%%%
%%% WHILE ON an INVALID_ARGUMENT report is `server_rejecting' (returned, its agent owed) and the per-
%%% REPORT cap of three returns (`invalid_returns_per_report') is PAUSED: a return is not counted
%%% against it, since with a latch there is no flapping to spend it on. The report's key is kept
%%% only so the release above can see it delivered. What bounds a loop is the per-AGENT cap alone:
%%% one agent is returned at most `invalid_returns_per_agent' times in all, whatever its frames; the
%%% next is `rejected' (lost). Its count lives apart from the window and the report keys and is kept
%%% for `invalid_return_memory_ms' (two generations of half of it), so a delivery of any report
%%% resets nothing: only time ages it out, and an agent that keeps being returned keeps its count
%%% (it is rewritten into the newer generation) until it stops, so the bound is per active run: an
%%% agent quiet for 30 to 60 minutes gets a fresh allowance. It is bounded in agents: at `Max' agents
%%% a NEW agent is lost rather than returned with no count at all (the one loop nothing else
%%% bounds), and one already counted goes on. A count is never evicted. The report keys are held for
%%% at most `Max' reports; a report that finds the map FULL is still returned (its agent's count
%%% bounds the loop) and has no key. A report with no fingerprint (its entry was gone) cannot be
%%% keyed and is lost.
%%%
%%% THE MEMORY. `Max' is ONE bound for all three maps (the window, the agents' counts and the report
%%% keys), derived by bound/2 from the hold's own limits so that the brake's worst case is a fixed
%%% share of the hold's byte budget (see bound/2). Answers are two generations of half a window on a
%%% fixed grid, so an answer counts for between half a window and a window and never longer. Rejecting
%%% and delivering agents are kept apart. When the window is full a NEW agent's answer evicts only
%%% an entry of its OWN kind, the older generation first (within a generation one, whichever the map
%%% yields first): a rejected answer a rejected entry, a delivered answer a delivered one. Evicting
%%% the other kind would let a flood of new identities move the rule: delivered ones evicting
%%% rejected entries would stop a real fault turning the brake ON, rejected ones evicting delivered
%%% entries would lower the denominator and turn it ON. With no entry of its own kind to evict the
%%% answer is not recorded and is counted in unrecorded/1, by kind. An agent already held is
%%% updated in place (an agent changing its own answer is no flood). It is memory only: a restart
%%% forgets all of it, the latch and every count, and gives every agent a fresh allowance.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_guardian_brake).

-export([new/0, new/1, bound/2, answer_invalid/4, answer_delivered/4, active/2, tracked/1, unrecorded/1,
         report_fingerprint/1, returns_tracked/1, agent_returns_tracked/1]).
-export_type([mem/0]).

-type fingerprint() :: binary() | undefined.
-type gens() :: {Cur :: #{term() => term()}, Prev :: #{term() => term()}}.
-type mem() :: #{max := pos_integer(),
                 on := boolean(),                %% the latch: ON until a release (see the module doc)
                 since := undefined | integer(), %% when it last turned ON
                 vote := undefined | {term(), integer()}, %% the first agent to show recovery, and when
                 gen := undefined | integer(),   %% when the current generation began
                 rej := gens(),                  %% agents whose latest answer is INVALID_ARGUMENT
                 del := gens(),                  %% agents whose latest answer is a delivery
                 rgen := undefined | integer(),  %% the same for the return counts
                 rets := gens(),                 %% {Agent, Fingerprint} => true: reports returned
                 acnt := gens(),                 %% Agent => returns so far, of any of its reports
                 unrec := #{rejected := non_neg_integer(), delivered := non_neg_integer()}}.

-spec new() -> mem().
new() -> new(yuzu_gw_guardian_constants:invalid_tracked_max()).

%% @doc A brake that holds at most Max agents' answers, Max agents' return counts and Max reports'
%% keys.
-spec new(pos_integer()) -> mem().
new(Max) ->
    #{max => Max, on => false, since => undefined, vote => undefined, gen => undefined, rej => {#{}, #{}}, del => {#{}, #{}},
      rgen => undefined, rets => {#{}, #{}}, acnt => {#{}, #{}}, unrec => #{rejected => 0, delivered => 0}}.

%% @doc The one bound Max of a brake for a hold of HoldEntries entries and HoldBytes frame bytes: the
%% larger of the default `invalid_tracked_max' and the hold's entry cap (a node configured for more
%% agents than the default still holds an answer of each), clamped so that ONE of the three maps
%% costs at most an eighth of the hold's byte budget at `invalid_entry_bytes' (150) a key: at the
%% default 256 MiB hold that is 223,696 (about 34 MB a map, 101 MB for the three flat), at a 1 GiB
%% hold 894,784 (about 134 MB a map). Never below 1.
-spec bound(pos_integer(), pos_integer()) -> pos_integer().
bound(HoldEntries, HoldBytes) ->
    Bytes = yuzu_gw_guardian_constants:invalid_entry_bytes(),
    Share = yuzu_gw_guardian_constants:invalid_budget_share(),
    max(1, min(max(yuzu_gw_guardian_constants:invalid_tracked_max(), HoldEntries),
               HoldBytes div (Share * Bytes))).

%% @doc The fingerprint of a report's frame: what a replay sends again unchanged.
%% A report's identity is what the release below trusts, and the frame is the agent's own bytes, so
%% it is a cryptographic one: the first 128 bits of SHA-256 over the frame's deterministic external
%% form. (A 32 bit hash let an agent make two different frames share it; 128 bits of SHA-256 cannot be
%% made to collide. The truncation keeps a report's key at the 150 bytes `invalid_entry_bytes' allows:
%% the full 32 bytes measured 166.)
-spec report_fingerprint(term()) -> binary().
report_fingerprint(Frame) ->
    binary:part(crypto:hash(sha256, term_to_binary(Frame, [deterministic])), 0, 16).

%% @doc Whether the brake is ON at Now (monotonic ms): the replay gate is a probe while it is. The
%% latch is read as it stands; Now only ages the counts.
-spec active(integer(), mem()) -> boolean().
active(Now, Mem) ->
    maps:get(on, rotate(Now, Mem)).

%% @doc How many agents the window holds an answer of.
-spec tracked(mem()) -> non_neg_integer().
tracked(#{rej := Rej, del := Del}) ->
    size_gens(Rej) + size_gens(Del).

%% @doc How many reports have a key.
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
-spec answer_invalid(term(), fingerprint(), integer(), mem()) ->
          {rejected | server_rejecting, mem()}.
answer_invalid(AgentId, Fp, Now, Mem0) ->
    Mem1 = latch(Now, record(AgentId, rejected, rotate(Now, Mem0))),
    case maps:get(on, Mem1) of
        false -> {rejected, Mem1};
        true  -> return_report({AgentId, Fp}, Mem1)
    end.

%% @doc AgentId's forward of the report with fingerprint Fp was delivered at Now: the agent is no
%% longer a rejecting one, that report's key is done with, and the brake is released when this is
%% the server accepting what it rejected (see the module doc).
-spec answer_delivered(term(), fingerprint(), integer(), mem()) -> mem().
answer_delivered(AgentId, Fp, Now, Mem0) ->
    Mem1 = record(AgentId, delivered, rotate(Now, Mem0)),
    WasReturned = was_returned({AgentId, Fp}, Mem1),
    release(AgentId, WasReturned, Now, forget_report({AgentId, Fp}, Mem1)).

%% The window's rule: the rejecting agents are the minimum and the fraction of those that answered.
rule_holds(#{rej := Rej} = Mem) ->
    R = size_gens(Rej),
    {Num, Den} = yuzu_gw_guardian_constants:invalid_burst_fraction(),
    R >= yuzu_gw_guardian_constants:invalid_burst_agents() andalso R * Den >= tracked(Mem) * Num.

%% The latch is set by an INVALID_ARGUMENT answer that finds the rule true, and by nothing else.
latch(_Now, #{on := true} = Mem) ->
    Mem;
latch(Now, Mem) ->
    case rule_holds(Mem) of
        true  -> Mem#{on := true, since := Now, vote := undefined};
        false -> Mem
    end.

%% A delivery is EVIDENCE of recovery when the brake is ON and it is a report the brake returned
%% (rule 1) or the brake has been ON for an hour with fewer agents than the burst minimum holding a
%% return count (rule 2). One agent's evidence never releases it: an agent decides what it sends and
%% when, so it must not be able to end the brake for the fleet, and the release needs the evidence of
%% TWO DISTINCT agents within `invalid_release_vote_ms'. The first agent's evidence is kept as a vote
%% (a vote of the same agent again changes nothing but its time); a different agent's, while the vote
%% stands, releases. The window's rejecting answers go with the release: nothing older than the
%% acceptance can turn it ON again. The vote is forgotten when the brake turns ON and when it
%% releases.
release(AgentId, WasReturned, Now, #{on := true, since := Since, acnt := Acnt, vote := Vote} = Mem) ->
    Idle = Now - Since >= yuzu_gw_guardian_constants:invalid_return_memory_ms()
           andalso size_gens(Acnt) < yuzu_gw_guardian_constants:invalid_burst_agents(),
    case WasReturned orelse Idle of
        false ->
            Mem;
        true ->
            Span = yuzu_gw_guardian_constants:invalid_release_vote_ms(),
            case Vote of
                {Other, At} when Other =/= AgentId, Now - At < Span ->
                    Mem#{on := false, since := undefined, vote := undefined, rej := {#{}, #{}}};
                _ ->
                    Mem#{vote := {AgentId, Now}}
            end
    end;
release(_AgentId, _WasReturned, _Now, Mem) ->
    Mem.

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
%% The returns
%%--------------------------------------------------------------------

%% While ON: the agent's count is below its cap and can be recorded, it is returned and its count
%% goes up; the report's key is recorded when the report map has room (and refreshed when it is
%% there), so a delivery of it can release the brake. Otherwise lost, nothing touched. There is no
%% per-report cap: it is paused while ON (see the module doc).
return_report({_Agent, undefined}, Mem) ->
    {rejected, Mem};
return_report({Agent, _Fp} = Key, #{rets := Rets, acnt := Acnt, max := Max} = Mem) ->
    A = count_gen(Agent, Acnt),
    case A < yuzu_gw_guardian_constants:invalid_returns_per_agent()
         andalso (A > 0 orelse size_gens(Acnt) < Max) of
        true ->
            Mem1 = Mem#{acnt := set_gen(Agent, A + 1, Acnt)},
            case in_gens(Key, Rets) orelse size_gens(Rets) < Max of
                true  -> {server_rejecting, Mem1#{rets := add_gen(Key, Rets)}};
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

was_returned({_Agent, undefined}, _Mem) ->
    false;
was_returned(Key, #{rets := Rets}) ->
    in_gens(Key, Rets).

forget_report({_Agent, undefined}, Mem) ->
    Mem;
forget_report(Key, #{rets := Rets} = Mem) ->
    Mem#{rets := drop_gen(Key, Rets)}.

%% The return counts (per report key and per agent) live for `invalid_return_memory_ms', in two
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
