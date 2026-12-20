%%%-------------------------------------------------------------------
%%% @doc Per-agent retry index for held Guardian forwards.
%%%
%%% A pure, process-free data structure: the upstream gen_server keeps one in
%%% its state. It indexes WHICH held frames are waiting to be sent and in what
%%% order; the frames themselves live in yuzu_gw_guardian_store, so this module
%%% holds only an opaque entry id and an attempts counter per entry. It is
%%% modelled on yuzu_gw_notify_queue but differs in the one way that matters:
%%% there is NO coalescing. Every Guardian event is a distinct fact, so two
%%% entries for one agent are two entries, never one replacing the other.
%%%
%%% Contract:
%%%
%%% - Per-agent first in first out. Entries of one agent leave in the order
%%%   they were put; entries of different agents have no mutual order.
%%% - One send in flight per agent. `next/2' takes the head entry of an agent
%%%   and marks it in flight; until `done/3' or `retry/3' reports its result
%%%   the agent is in neither the ready ring nor the waiting set, so `next/2'
%%%   cannot return a second entry for it. `put/5' on an agent with a send in
%%%   flight only appends.
%%% - Round robin. Agents that are ready (a non-empty FIFO, nothing in flight,
%%%   backoff elapsed) sit in a ring; `next/2' pops the front agent and an agent
%%%   that still has entries after a result goes to the BACK of the ring, so one
%%%   agent with a deep backlog cannot starve the others. The ring is an ordered set of
%%%   {ticket, agent}, the ticket a counter that only rises, so the front is the smallest
%%%   and an agent can be taken out of the middle (`remove/2' does).
%%% - A retried entry goes back to the HEAD of its agent's FIFO with its attempts
%%%   counter raised by one, so a failed head is the next thing that agent sends
%%%   and per-agent order is never broken. The consequence is deliberate: an entry
%%%   that keeps failing blocks the entries behind it for that agent until the
%%%   caller retires it (the caller owns the give-up rules; this module only
%%%   counts).
%%% - Backoff is per agent, not per entry. Each `retry/3' raises the agent's
%%%   consecutive-failure count and sets its due time to
%%%   `Now + min(15000, 500 * 2^(Fails - 1))' milliseconds multiplied by a
%%%   factor between 0.5 and 1.0 (`0.5 + 0.5 * R' for R in [0.0, 1.0]), so the
%%%   first delay is 250 to 500 ms and the delay never exceeds 15000 ms. An agent
%%%   whose due time is in the future waits in a set ordered by due time and is
%%%   moved to the ring by `next/2' when `Now' reaches it. A delivered result
%%%   resets the count and the due time. A retired result (a give-up) keeps the
%%%   count, so an agent that keeps producing poison entries is not retried
%%%   faster for it; the count is forgotten only when the agent has no entries
%%%   left.
%%% - The random source is injectable (`new/1', key `rand') so tests are
%%%   deterministic. It is a fun of arity 0 returning a float in [0.0, 1.0];
%%%   the default is `rand:uniform/0'. A value outside that range is clamped.
%%% - Time is always passed in (milliseconds, any monotonic origin); the module
%%%   never reads a clock.
%%% - `remove/2' takes a queued entry out of the index without sending it (the
%%%   caller expired it). An entry in flight cannot be removed: its result is
%%%   still to come. The removal is LAZY and O(1): the id leaves the id map (so
%%%   the counts are right at once) and a tombstone is recorded, while the entry
%%%   itself stays in the agent's FIFO until `next/2' pops it and, seeing the
%%%   tombstone, skips it. `next/2' may never run for a long time (the caller sends
%%%   nothing while its breaker is open and only removes), so the FIFO is compacted
%%%   by `remove/2' itself once more than half of it is dead (and at least 8 entries,
%%%   or all of it): O(1) amortized, and the garbage an agent holds is bounded by its
%%%   live entries. An agent that `remove/2' leaves with nothing queued and nothing in
%%%   flight is forgotten THERE, out of the map and out of the ring or the waiting set
%%%   (O(log n)), so the index never keeps an agent only because it once held an entry:
%%%   after an outage in which every held entry of N agents expired it holds no agent, and
%%%   `next/2' has nothing to walk. (It used to be forgotten when `next/2' reached it, and
%%%   `next/2' threw away the cleaned index when it answered `empty' or `wait', so the
%%%   caller kept N agents and walked them on every quiet drain.) An agent with a send in
%%%   flight stays until its result arrives, and `done/3' forgets it then if what is left
%%%   in its FIFO is only entries `remove/2' took out (it counts the LIVE entries, the
%%%   FIFO's length less the dead, never whether the FIFO is empty), tombstones included.
%%%   So no agent in the ring or the waiting set lacks a live entry, and `next/2' relies on it.
%%% - Ids are unique across the index. `put/5' of an id that is already held
%%%   (queued or in flight) is reported `duplicate' and changes nothing, so a
%%%   recovery scan and a late wake-up that name the same entry cannot queue it
%%%   twice.
%%%
%%% Internally a map AgentId => agent record (a `queue' of {Id, Attempts}, the
%%% in-flight entry, the failure count, the due time and where the agent sits),
%%% a `gb_sets' of {Ticket, AgentId} for ready agents, a `gb_sets' of {Due, AgentId} for
%%% agents in backoff, a map Id => AgentId for the duplicate check, and a map
%%% {AgentId, Id} => count of tombstones for entries `remove/2' left in a FIFO. An agent with
%%% nothing queued and nothing in flight is removed from the map. Every operation is O(1)
%%% amortized except the placement of an agent (into the ring or the waiting set), its
%%% movement out of the waiting set and its removal, which are O(log n) each.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_guardian_queue).

-export([new/0, new/1, put/5, next/2, retry/3, done/3, remove/2, next_due/1, backoff_ms/2,
         size/1, queued/1, in_flight/1, agent_entries/2, agent_in_flight/2, fails/2,
         contains/2, internal_size/1, agent_count/1, placed_count/1]).

-export_type([t/0, agent/0, id/0]).

-define(BASE_BACKOFF_MS, 500).
-define(MAX_BACKOFF_MS, 15000).
%% remove/2 compacts an agent's FIFO when more than half of it is dead and at least
%% this many entries are (or all of it is).
-define(COMPACT_MIN_DEAD, 8).

-type agent() :: term().
-type id() :: term().
-type entry() :: {id(), non_neg_integer()}.

%% Due time of an agent with no backoff: before every possible reading of
%% erlang:monotonic_time/1, which may be negative.
-define(READY, -4611686018427387904).

-record(ag, {
    fifo     :: queue:queue(entry()),
    len      = 0 :: non_neg_integer(),   %% entries in fifo, removed (dead) ones included
    dead     = 0 :: non_neg_integer(),   %% of those, entries remove/2 took out
    inflight = none :: none | entry(),
    fails    = 0 :: non_neg_integer(),
    due      = ?READY :: integer(),
    loc      = none :: none | ring | waiting,
    %% the ring ticket while loc = ring (the agent's key in the ring), else unused
    ticket   = 0 :: non_neg_integer()
}).

-record(gq, {
    agents  = #{} :: #{agent() => #ag{}},
    ring    :: gb_sets:set({non_neg_integer(), agent()}),
    next_ticket = 0 :: non_neg_integer(),
    waiting :: gb_sets:set({integer(), agent()}),
    ids     = #{} :: #{id() => agent()},
    %% {AgentId, Id} => how many entries of that id still sit in that agent's FIFO
    %% although remove/2 took them out (skipped by next/2 when popped).
    tombs   = #{} :: #{{agent(), id()} => pos_integer()},
    inflight_n = 0 :: non_neg_integer(),
    rand    :: fun(() -> float())
}).

-opaque t() :: #gq{}.

%% @doc An empty index with the default random source.
-spec new() -> t().
new() ->
    new(#{}).

%% @doc An empty index. Option `rand': a fun of arity 0 returning a float in
%% [0.0, 1.0] (the jitter source).
-spec new(#{rand => fun(() -> float())}) -> t().
new(Opts) when is_map(Opts) ->
    Rand = maps:get(rand, Opts, fun rand:uniform/0),
    #gq{ring = gb_sets:new(), waiting = gb_sets:new(), rand = Rand}.

%% @doc Append an entry for AgentId at the tail of its FIFO with the given
%% attempts counter (0 for a fresh entry; a recovered entry carries its stored
%% count). `Now' decides whether an idle agent is ready or still in backoff.
%% `duplicate' means the id is already held and nothing changed.
-spec put(agent(), id(), non_neg_integer(), integer(), t()) -> {queued | duplicate, t()}.
put(AgentId, Id, Attempts, Now, #gq{agents = Agents, ids = Ids} = Q)
  when is_integer(Attempts), Attempts >= 0, is_integer(Now) ->
    case maps:is_key(Id, Ids) of
        true ->
            {duplicate, Q};
        false ->
            Ag0 = maps:get(AgentId, Agents, #ag{fifo = queue:new()}),
            Ag1 = Ag0#ag{fifo = queue:in({Id, Attempts}, Ag0#ag.fifo), len = Ag0#ag.len + 1},
            Q1 = Q#gq{ids = Ids#{Id => AgentId}},
            {queued, place(AgentId, Ag1, Now, Q1)}
    end.

%% @doc Take the next entry to send: the head entry of the agent at the front
%% of the ring, now marked in flight. `{wait, Due}' means nothing is ready but
%% an agent is in backoff until Due; `empty' means nothing is queued (entries
%% in flight do not count). The returned attempts counter is the number of
%% failed attempts so far (0 on the first send).
-spec next(integer(), t()) ->
          {ok, agent(), id(), non_neg_integer(), t()} | {wait, integer()} | empty.
next(Now, Q0) when is_integer(Now) ->
    #gq{ring = Ring, waiting = Waiting, agents = Agents} = Q = promote(Now, Q0),
    case gb_sets:is_empty(Ring) of
        false ->
            {{_Ticket, AgentId}, Ring1} = gb_sets:take_smallest(Ring),
            #ag{fifo = Fifo} = Ag = maps:get(AgentId, Agents),
            case pop_live(AgentId, Fifo, Q#gq.tombs, 0) of
                {empty, _Tombs, _Dropped} ->
                    %% Unreachable, and not handled: an agent is in the ring only with a live
                    %% entry (remove/2 and done/3 forget one that has none), so a walk here that
                    %% finds none is a broken index. Answering `empty' or `{wait, Due}' would
                    %% hand the caller no index (the cleaned one would be thrown away: the leak
                    %% this module's header describes), so the broken index is not run on.
                    erlang:error({guardian_queue_invariant, ring_agent_without_a_live_entry});
                {{Id, Attempts} = Entry, Fifo1, Tombs1, Dropped} ->
                    Ag1 = Ag#ag{fifo = Fifo1, inflight = Entry, loc = none,
                                len = Ag#ag.len - Dropped - 1, dead = Ag#ag.dead - Dropped},
                    {ok, AgentId, Id, Attempts,
                     Q#gq{ring = Ring1, agents = Agents#{AgentId := Ag1}, tombs = Tombs1,
                          inflight_n = Q#gq.inflight_n + 1}}
            end;
        true ->
            case gb_sets:is_empty(Waiting) of
                true ->
                    empty;
                false ->
                    {Due, _} = gb_sets:smallest(Waiting),
                    {wait, Due}
            end
    end.

%% @doc The send for AgentId's in-flight entry failed and is to be retried:
%% the entry returns to the head of the agent's FIFO with its attempts raised by
%% one, the agent's failure count rises and its due time is set by the backoff.
%% Returns the entry's new attempts counter and the due time.
-spec retry(agent(), integer(), t()) ->
          {ok, non_neg_integer(), integer(), t()} | {error, not_in_flight}.
retry(AgentId, Now, #gq{agents = Agents, rand = Rand} = Q) when is_integer(Now) ->
    case Agents of
        #{AgentId := #ag{inflight = {Id, Attempts}, fails = Fails0, fifo = Fifo} = Ag} ->
            Fails = Fails0 + 1,
            Due = Now + backoff_ms(Fails, Rand()),
            Attempts1 = Attempts + 1,
            Ag1 = Ag#ag{fifo = queue:in_r({Id, Attempts1}, Fifo), len = Ag#ag.len + 1,
                        inflight = none, fails = Fails, due = Due},
            Q1 = Q#gq{inflight_n = Q#gq.inflight_n - 1},
            {ok, Attempts1, Due, place(AgentId, Ag1, Now, Q1)};
        _ ->
            {error, not_in_flight}
    end.

%% @doc The send for AgentId's in-flight entry is finished and the entry leaves
%% the index: `delivered' (the server took it) resets the agent's backoff;
%% `retired' (a give-up) keeps it. An agent that still has entries goes to the
%% back of the ring.
-spec done(agent(), delivered | retired, t()) -> {ok, t()} | {error, not_in_flight}.
done(AgentId, Outcome, #gq{agents = Agents, ids = Ids} = Q)
  when Outcome =:= delivered; Outcome =:= retired ->
    case Agents of
        #{AgentId := #ag{inflight = {Id, _}} = Ag0} ->
            Ag1 = case Outcome of
                      delivered -> Ag0#ag{inflight = none, fails = 0, due = ?READY};
                      retired   -> Ag0#ag{inflight = none}
                  end,
            Q1 = Q#gq{ids = maps:remove(Id, Ids), inflight_n = Q#gq.inflight_n - 1},
            {ok, settle_agent(AgentId, Ag1, Q1)};
        _ ->
            {error, not_in_flight}
    end.

%% @doc Take a queued entry out of the index. `{error, in_flight}' when its send
%% is in flight (nothing changed), `{error, unknown}' when the id is not held.
-spec remove(id(), t()) -> {ok, agent(), t()} | {error, in_flight | unknown}.
remove(Id, #gq{ids = Ids, agents = Agents, tombs = Tombs} = Q) ->
    case Ids of
        #{Id := AgentId} ->
            #ag{inflight = InFlight, dead = Dead} = Ag = maps:get(AgentId, Agents),
            case InFlight of
                {Id, _} ->
                    {error, in_flight};
                _ ->
                    %% Lazy: the FIFO is left alone (a filter over it would cost
                    %% the agent's whole depth per removal); next/2 skips the entry,
                    %% and the FIFO is compacted once most of it is dead.
                    Key = {AgentId, Id},
                    Tombs1 = Tombs#{Key => maps:get(Key, Tombs, 0) + 1},
                    {Ag1, Tombs2} = maybe_compact(AgentId, Ag#ag{dead = Dead + 1}, Tombs1),
                    Q1 = Q#gq{ids = maps:remove(Id, Ids), tombs = Tombs2,
                              agents = Agents#{AgentId := Ag1}},
                    %% Its last live entry: no send in flight and nothing live in the FIFO is an
                    %% agent with nothing left to offer (the FIFO was compacted away above when
                    %% all of it was dead).
                    case Ag1#ag.inflight =:= none andalso live(Ag1) =:= 0 of
                        true  -> {ok, AgentId, forget_idle(AgentId, Ag1, Q1)};
                        false -> {ok, AgentId, Q1}
                    end
            end;
        _ ->
            {error, unknown}
    end.

%% @doc The earliest due time among agents in backoff, or `none'. For arming a
%% timer after an operation other than `next/2' (which reports it as `{wait, Due}').
-spec next_due(t()) -> integer() | none.
next_due(#gq{waiting = Waiting}) ->
    case gb_sets:is_empty(Waiting) of
        true  -> none;
        false -> {Due, _} = gb_sets:smallest(Waiting), Due
    end.

%% @doc The backoff delay in milliseconds after `Fails' (1 or more) consecutive
%% failures for a random draw R in [0.0, 1.0]: 500 ms doubling to 15000 ms, times
%% `0.5 + 0.5 * R'. Pure; exported so the rule can be tested directly.
-spec backoff_ms(pos_integer(), float()) -> pos_integer().
backoff_ms(Fails, R) when is_integer(Fails), Fails >= 1 ->
    Base = min(?MAX_BACKOFF_MS, ?BASE_BACKOFF_MS bsl min(Fails - 1, 16)),
    Factor = 0.5 + 0.5 * clamp01(R),
    max(1, trunc(Base * Factor)).

%% @doc Entries held: queued plus in flight.
-spec size(t()) -> non_neg_integer().
size(#gq{ids = Ids}) ->
    map_size(Ids).

%% @doc Entries queued (not in flight).
-spec queued(t()) -> non_neg_integer().
queued(#gq{ids = Ids, inflight_n = N}) ->
    map_size(Ids) - N.

%% @doc Agents with a send in flight, which is also the number of sends in flight.
-spec in_flight(t()) -> non_neg_integer().
in_flight(#gq{inflight_n = N}) ->
    N.

%% @doc The entries queued for AgentId, head first (in flight and removed ones
%% excluded). O(n) in the agent's queue: for tests and diagnostics only.
-spec agent_entries(agent(), t()) -> [entry()].
agent_entries(AgentId, #gq{agents = Agents, tombs = Tombs}) ->
    case Agents of
        #{AgentId := #ag{fifo = Fifo}} ->
            {Live, _} = live_entries(AgentId, queue:to_list(Fifo), Tombs),
            Live;
        _ -> []
    end.

%% @doc The entry AgentId has in flight, or `none'.
-spec agent_in_flight(agent(), t()) -> none | entry().
agent_in_flight(AgentId, #gq{agents = Agents}) ->
    case Agents of
        #{AgentId := #ag{inflight = E}} -> E;
        _ -> none
    end.

%% @doc The agent's consecutive-failure count (0 when unknown).
-spec fails(agent(), t()) -> non_neg_integer().
fails(AgentId, #gq{agents = Agents}) ->
    case Agents of
        #{AgentId := #ag{fails = F}} -> F;
        _ -> 0
    end.

%% @doc Whether the id is held (queued or in flight). O(1).
-spec contains(id(), t()) -> boolean().
contains(Id, #gq{ids = Ids}) ->
    maps:is_key(Id, Ids).

%% @doc The number of cells the index keeps beyond the held ids: entries still in
%% agents' FIFOs (removed ones included) plus tombstones. For tests and diagnostics.
-spec internal_size(t()) -> non_neg_integer().
internal_size(#gq{agents = Agents, tombs = Tombs}) ->
    maps:fold(fun(_, #ag{len = Len}, Acc) -> Acc + Len end, 0, Agents) + map_size(Tombs).

%% @doc The agents the index keeps a record of (queued, in flight or in backoff). For tests and
%% diagnostics.
-spec agent_count(t()) -> non_neg_integer().
agent_count(#gq{agents = Agents}) ->
    map_size(Agents).

%% @doc The agents placed to be offered: in the ring plus in the waiting set. For tests and
%% diagnostics.
-spec placed_count(t()) -> non_neg_integer().
placed_count(#gq{ring = Ring, waiting = Waiting}) ->
    gb_sets:size(Ring) + gb_sets:size(Waiting).

%%%===================================================================
%%% Internal
%%%===================================================================

%% Pop the head entry of an agent's FIFO that is still held, discarding the
%% tombstoned ones in front of it (Dropped counts them). `empty' when nothing live
%% is left.
pop_live(AgentId, Fifo, Tombs, Dropped) ->
    case queue:out(Fifo) of
        {empty, _} ->
            {empty, Tombs, Dropped};
        {{value, {Id, _} = Entry}, Fifo1} ->
            Key = {AgentId, Id},
            case Tombs of
                #{Key := 1} -> pop_live(AgentId, Fifo1, maps:remove(Key, Tombs), Dropped + 1);
                #{Key := N} -> pop_live(AgentId, Fifo1, Tombs#{Key := N - 1}, Dropped + 1);
                _           -> {Entry, Fifo1, Tombs, Dropped}
            end
    end.

%% The entries of a FIFO (as a list, head first) that are still held, and the
%% tombstones with the ones consumed on the way taken out.
live_entries(AgentId, List, Tombs) ->
    {Rev, Tombs1} =
        lists:foldl(fun({Id, _} = Entry, {Acc, T}) ->
                        Key = {AgentId, Id},
                        case T of
                            #{Key := 1} -> {Acc, maps:remove(Key, T)};
                            #{Key := N} -> {Acc, T#{Key := N - 1}};
                            _           -> {[Entry | Acc], T}
                        end
                    end, {[], Tombs}, List),
    {lists:reverse(Rev), Tombs1}.

%% Drop the dead entries of an agent's FIFO when more than half of it is dead and at
%% least ?COMPACT_MIN_DEAD are (or all of it is): a walk that pays for itself, because
%% it follows at least as many removals as it keeps entries.
maybe_compact(AgentId, #ag{fifo = Fifo, len = Len, dead = Dead} = Ag, Tombs)
  when Dead * 2 > Len, (Dead >= ?COMPACT_MIN_DEAD orelse Dead =:= Len) ->
    {Live, Tombs1} = live_entries(AgentId, queue:to_list(Fifo), Tombs),
    {Ag#ag{fifo = queue:from_list(Live), len = Len - Dead, dead = 0}, Tombs1};
maybe_compact(_AgentId, Ag, Tombs) ->
    {Ag, Tombs}.

clamp01(R) when R < 0.0 -> 0.0;
clamp01(R) when R > 1.0 -> 1.0;
clamp01(R) -> R.

%% Store the agent and, when it is idle (nothing in flight, not already placed)
%% and has entries, put it in the ring or the waiting set by its due time.
place(AgentId, #ag{inflight = none, loc = none, fifo = Fifo, due = Due} = Ag, Now,
      #gq{agents = Agents} = Q) ->
    case queue:is_empty(Fifo) of
        true ->
            Q#gq{agents = Agents#{AgentId => Ag}};
        false when Due =< Now ->
            ring_in(AgentId, Ag, Q);
        false ->
            Q#gq{agents = Agents#{AgentId => Ag#ag{loc = waiting}},
                 waiting = gb_sets:add({Due, AgentId}, Q#gq.waiting)}
    end;
place(AgentId, Ag, _Now, #gq{agents = Agents} = Q) ->
    Q#gq{agents = Agents#{AgentId => Ag}}.

%% After a result: an agent with entries left goes to the back of the ring (its
%% due time was already reached when it was taken); one with none is forgotten.
%% It is the entries the agent still has LIVE that decide, not the FIFO: one that holds only
%% entries remove/2 took out (the last-queued entry expired while an earlier one was in flight)
%% has nothing to offer, and next/2 would only find that out later and could not hand the
%% cleaned index back.
settle_agent(AgentId, Ag, Q) ->
    case live(Ag) of
        0 -> forget_idle(AgentId, Ag, Q);
        _ -> ring_in(AgentId, Ag, Q)
    end.

%% The entries of the agent's FIFO that are still held (the FIFO's length less the dead ones).
live(#ag{len = Len, dead = Dead}) ->
    Len - Dead.

%% Forget an agent that has nothing live and nothing in flight, and the tombstones of the
%% removed entries still in its FIFO (a walk that follows at least as many removals as it
%% visits entries).
forget_idle(AgentId, #ag{fifo = Fifo, dead = Dead} = Ag, #gq{tombs = Tombs} = Q) ->
    Q1 = case Dead of
             0 -> Q;
             _ -> {[], Tombs1} = live_entries(AgentId, queue:to_list(Fifo), Tombs),
                  Q#gq{tombs = Tombs1}
         end,
    forget(AgentId, Ag, Q1).

%% Put the agent at the back of the ring: its ticket is higher than every ticket given before.
ring_in(AgentId, Ag, #gq{agents = Agents, ring = Ring, next_ticket = T} = Q) ->
    Q#gq{agents = Agents#{AgentId => Ag#ag{loc = ring, ticket = T}},
         ring = gb_sets:add({T, AgentId}, Ring), next_ticket = T + 1}.

%% Take an agent with nothing left to offer out of the map and out of wherever it is placed.
forget(AgentId, #ag{loc = Loc, ticket = Ticket, due = Due}, #gq{agents = Agents} = Q) ->
    Q1 = Q#gq{agents = maps:remove(AgentId, Agents)},
    case Loc of
        ring    -> Q1#gq{ring = gb_sets:delete({Ticket, AgentId}, Q1#gq.ring)};
        waiting -> Q1#gq{waiting = gb_sets:delete({Due, AgentId}, Q1#gq.waiting)};
        none    -> Q1
    end.

%% Move every agent whose due time has been reached from the waiting set to the
%% ring, earliest due time first.
promote(Now, #gq{waiting = Waiting} = Q) ->
    case gb_sets:is_empty(Waiting) of
        true ->
            Q;
        false ->
            {Due, AgentId} = gb_sets:smallest(Waiting),
            case Due =< Now of
                true ->
                    #gq{agents = Agents} = Q,
                    Ag = maps:get(AgentId, Agents),
                    promote(Now, ring_in(AgentId, Ag,
                                         Q#gq{waiting = gb_sets:delete({Due, AgentId}, Waiting)}));
                false ->
                    Q
            end
    end.
