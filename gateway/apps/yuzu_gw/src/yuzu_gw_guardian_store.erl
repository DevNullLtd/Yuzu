%%%-------------------------------------------------------------------
%%% @doc Durable-in-process hold store for Guardian forwards.
%%%
%%% The frames of held Guardian events live in ONE public named ETS table that
%%% yuzu_gw_sup creates in its init/1 (`ensure_table/0'), so the supervisor owns
%%% it. A crash or restart of yuzu_gw_upstream therefore does not lose a frame:
%%% the restarted process rebuilds its index (yuzu_gw_guardian_queue) from
%%% `scan/0'. The table dies with the node (or with the supervisor), which
%%% always breaks every agent stream; that case is the agents' to recover.
%%%
%%% Contract:
%%%
%%% - `admit/2,3' stores the frame VERBATIM (never rewritten, never decoded) and
%%%   returns its sequence number, a node-wide increasing integer that is the
%%%   entry's id. The entries of one agent are in admission order when one
%%%   process admits for that agent at a time, which is how the gateway calls it
%%%   (the agent's own process).
%%% - One size rule, then four bounds, in this order. The size rule caps the whole report
%%%   at 128 KiB: a frame is refused as `too_large', before anything is reserved, when
%%%   its `payload' is longer than 128 KiB (`max_payload_bytes/0') OR its encoded size
%%%   as a whole (`frame_bytes/1': every field, `output' and `error' included) is over
%%%   128 KiB plus a 4 KiB allowance for the wrapper (`max_frame_bytes/0'). The payload
%%%   is the serialized event the agent sends; a legitimate frame is a few hundred
%%%   bytes to a few KiB, the largest one the agent can build from bounded fields is
%%%   about 66.5 KB, and the registry value and detail fields it does not bound take
%%%   up the rest. The agent sets only plugin, action, status and payload, and the
%%%   decoded wrapper around an empty payload measures 168 bytes, so the allowance is
%%%   about 24 times what a real frame needs; it is there so a frame at the payload cap
%%%   is never refused for its wrapper, and the whole-frame bound stops an agent
%%%   putting the bulk in a field the payload bound does not see. The bounds: per agent entry count and per agent frame bytes (both
%%%   refuse as `agent_full'), node-wide entry count (`queue_full') and node-wide
%%%   frame bytes (`bytes_full'). The per agent byte bound is derived, not an operator
%%%   key: max(1 MiB, guardian_hold_max_bytes div 16) (see `agent_bytes_limit/1'). The
%%%   budget is at least 8 MiB (16 shares of four maximum-size frames each); the 1 MiB floor
%%%   (eight maximum-size frames) binds from 8 MiB to 16 MiB, where it keeps the share at
%%%   eight frames (1/8 of an 8 MiB budget); from 16 MiB up the share is 1/16. Without the share the entry cap alone lets one agent
%%%   of large frames take the whole byte budget and leave every other agent
%%%   `bytes_full'; with it no agent holds more than 1/16 of the budget.
%%%   A refusal NEVER evicts or alters a held entry and leaves every counter as it
%%%   found it. The bounds are reserved with atomic counters before the row is
%%%   written, so the stored totals never exceed a bound; under concurrent
%%%   admission a refusal may come marginally early (a concurrent admission that
%%%   is itself about to be refused briefly holds a reservation).
%%% - Bytes are the external size of the WHOLE stored frame (`frame_bytes/1'),
%%%   never the size of one field. The frame is the agent's CommandResponse
%%%   verbatim, the forward RPC carries all of it, and an agent controls every
%%%   field (output and error as much as the payload), so counting only the
%%%   payload would let an agent hold more than the byte bound. The frame is not
%%%   stripped before admission: frames are held unaltered.
%%% - `take/1' marks an entry in flight and returns it; the entry STAYS in the
%%%   table. `release/2' clears the mark and records a new attempts counter
%%%   (the entry is to be retried). `delete/1' removes the entry (delivered, or
%%%   a counted give-up) and frees its bounds; it is idempotent and frees them
%%%   once.
%%% - `scan/0' returns every held entry in admission order, so per-agent order
%%%   is preserved, each with its attempts counter, its admission time and
%%%   `in_flight' set when a send was in flight when it was last marked. The
%%%   caller of a recovery raises the attempts of in-flight entries (that send
%%%   may have been lost with the process) and releases them. A scan can include
%%%   an entry whose wake-up message is also on its way to the caller; the index
%%%   (yuzu_gw_guardian_queue) reports a second put of the same id as a duplicate.
%%% - Each entry records its admission time (the caller's monotonic
%%%   milliseconds) for the hold TTL. `expired/2' applies the TTL.
%%%
%%% Bounds are optional application environment keys with in-code defaults,
%%% read once, when the table is created, through yuzu_gw_env:env_int/4 (an
%%% invalid value is logged and replaced by its default):
%%%   guardian_hold_max            entries, node-wide        250000   (1000 .. 1000000)
%%%   guardian_hold_max_bytes      frame bytes, node-wide    256 MiB  (8 MiB .. 1 GiB)
%%%                                when unset, the default is clamped to 0.15 of the
%%%                                memory limit the memory shedder reads, when that is
%%%                                known, but never below 8 MiB (a warning is logged
%%%                                when the floor decides); an explicit value is never
%%%                                clamped, and one below 8 MiB is invalid and falls back
%%%                                to that default
%%%   guardian_hold_max_per_agent  entries per agent         512      (16 .. 10000)
%%%   guardian_hold_ttl_ms         hold time to live         600000   (10000 .. 600000)
%%%
%%% Table layout (an `ordered_set', so the lowest sequence number, the oldest held
%%% entry, is `ets:first/1' and `oldest/0' reads it without copying a frame):
%%% `{Seq, AgentId, Frame, Bytes, AdmittedMs, Attempts, InFlight}' per entry, `{{agent, AgentId}, Count, Bytes}' per agent
%%% that holds entries (both counters move in one atomic update), and one `{meta, Atomics, Max, MaxBytes, MaxPerAgent, TtlMs}' row.
%%% The atomics hold the node-wide entry count, the byte total and the sequence.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_guardian_store).

-export([ensure_table/0, ensure_table/1, ensure_table/2, delete_table/0, admit/2, admit/3, take/1, release/2, delete/1,
         scan/0, oldest/0, oldest_idle/0, counts/0, agent_count/1, agent_bytes/1, agent_bytes_limit/1, default_max_bytes/1, max_payload_bytes/0, max_frame_bytes/0, limits/0, ttl_ms/0, expired/2, frame_bytes/1]).

-export_type([entry/0, refusal/0, limits/0]).

-define(TABLE, yuzu_gw_guardian_hold).

-define(DEFAULT_MAX, 250000).
-define(DEFAULT_MAX_BYTES, 268435456).          %% 256 MiB
-define(DEFAULT_MAX_PER_AGENT, 512).
%% The lowest valid guardian_hold_max_bytes (8 MiB), and the least the default is clamped to.
-define(MIN_MAX_BYTES, 8388608).
%% The largest payload a frame may carry (128 KiB), the same bound and unit as the
%% agent's resend tail. Above it a frame is refused as `too_large'.
-define(MAX_PAYLOAD_BYTES, 131072).
%% The whole encoded frame may be this much over the payload cap (4 KiB): the wrapper of a
%% real frame is 168 bytes (measured), so a frame at the payload cap always fits.
-define(FRAME_ALLOWANCE_BYTES, 4096).
%% Where a test's replacement of the whole-frame bound lives (see ensure_table/2).
-define(FRAME_KEY, {?MODULE, max_frame_bytes}).
%% One agent's share of the byte budget is 1/16 of it, never below 1 MiB (eight frames of
%% the largest payload). A valid budget is at least 8 MiB, whose 1/16 is 512 KiB (four such
%% frames), so the floor decides the share for a budget below 16 MiB and is a backstop
%% for a table created with a lower minimum in a test.
-define(AGENT_BYTES_DIVISOR, 16).
-define(AGENT_BYTES_FLOOR, 1048576).
%% The default byte budget is at most this fraction of the memory limit, so the hold
%% cannot alone take the memory the shedder's high-water mark (0.75) is measured from.
-define(MEMORY_FRACTION, 0.15).
-define(DEFAULT_TTL_MS, 600000).

-define(I_COUNT, 1).
-define(I_BYTES, 2).
-define(I_SEQ, 3).

-type entry() :: #{seq := pos_integer(), agent := term(), frame := term(),
                   bytes := non_neg_integer(), admitted_ms := integer(),
                   attempts := non_neg_integer(), in_flight := boolean()}.
%% `unavailable' is returned when the table does not exist (the supervisor has not
%% created it); the caller gives it up like any other refusal (counted lost).
-type refusal() :: queue_full | bytes_full | agent_full | too_large | unavailable.
-type limits() :: #{max := pos_integer(), max_bytes := pos_integer(),
                    max_per_agent := pos_integer(), ttl_ms := pos_integer()}.

%%--------------------------------------------------------------------
%% Table
%%--------------------------------------------------------------------

%% @doc Create the table and its counters if it does not exist; the calling
%% process becomes the table's owner. Idempotent. Reads the bound keys now; a
%% later change of the environment has no effect on an existing table.
-spec ensure_table() -> ok.
ensure_table() ->
    ensure_table(fun yuzu_gw_memory_shedder:system_memory_bytes/0).

%% @doc ensure_table/0 with the memory limit read through MemoryFun (the shedder's
%% own source in production; a stub in tests). It returns the limit in bytes or
%% `undefined' when none is known, in which case the byte default stays 256 MiB.
-spec ensure_table(fun(() -> non_neg_integer() | undefined)) -> ok.
ensure_table(MemoryFun) when is_function(MemoryFun, 0) ->
    ensure_table(MemoryFun, #{}).

%% @doc ensure_table/1 with Options, a seam for tests; production never passes any.
%% `min_max_bytes' replaces the 8 MiB lowest valid byte budget, so a test can fill a small
%% budget; `max_frame_bytes' replaces the whole-frame bound (128 KiB plus 4 KiB), so a test
%% of the byte bounds can hold large frames. delete_table/0 removes the second one.
-spec ensure_table(fun(() -> non_neg_integer() | undefined),
                   #{min_max_bytes => pos_integer(), max_frame_bytes => pos_integer()}) -> ok.
ensure_table(MemoryFun, Options) when is_function(MemoryFun, 0), is_map(Options) ->
    MinBytes = maps:get(min_max_bytes, Options, ?MIN_MAX_BYTES),
    case maps:find(max_frame_bytes, Options) of
        {ok, FrameMax} -> persistent_term:put(?FRAME_KEY, FrameMax);
        error          -> ok
    end,
    case ets:whereis(?TABLE) of
        undefined ->
            ?TABLE = ets:new(?TABLE, [named_table, public, ordered_set, {read_concurrency, true},
                                      {write_concurrency, true}]),
            Atomics = atomics:new(3, [{signed, true}]),
            Max = yuzu_gw_env:env_int(guardian_hold_max, ?DEFAULT_MAX, 1000, 1000000),
            Default = default_max_bytes_logged(MemoryFun, MinBytes),
            %% env_int/4 returns Default for an unset or invalid key, so only a valid
            %% explicit value escapes the clamp.
            MaxBytes = yuzu_gw_env:env_int(guardian_hold_max_bytes, Default,
                                           MinBytes, 1073741824),
            PerAgent = yuzu_gw_env:env_int(guardian_hold_max_per_agent, ?DEFAULT_MAX_PER_AGENT,
                                           16, 10000),
            Ttl = yuzu_gw_env:env_int(guardian_hold_ttl_ms, ?DEFAULT_TTL_MS, 10000, 600000),
            true = ets:insert(?TABLE, {meta, Atomics, Max, MaxBytes, PerAgent, Ttl}),
            ok;
        _ ->
            ok
    end.

%% @doc The byte budget used when the operator sets none, for a memory limit of
%% MemoryLimit bytes (`undefined' when none is known): 256 MiB, or 0.15 of the limit
%% when that is smaller, never below the 8 MiB floor of the key's range.
-spec default_max_bytes(non_neg_integer() | undefined) -> pos_integer().
default_max_bytes(MemoryLimit) ->
    default_max_bytes(MemoryLimit, ?MIN_MAX_BYTES).

default_max_bytes(MemoryLimit, MinBytes) when is_integer(MemoryLimit), MemoryLimit >= 0 ->
    max(MinBytes, min(?DEFAULT_MAX_BYTES, trunc(MemoryLimit * ?MEMORY_FRACTION)));
default_max_bytes(_Unknown, _MinBytes) ->
    ?DEFAULT_MAX_BYTES.

%% The default for a table being created: only an unset key reaches it (an explicit
%% value never does, see ensure_table/2), so the line is logged for a clamped default
%% only: an info line for 0.15 of the limit, a warning when the 8 MiB floor decided
%% (0.15 of the limit is below it, so the hold may be a larger share of the memory
%% than the 0.15 the clamp aims at).
default_max_bytes_logged(MemoryFun, MinBytes) ->
    Limit = try MemoryFun() catch _:_ -> undefined end,
    case default_max_bytes(Limit, MinBytes) of
        ?DEFAULT_MAX_BYTES ->
            ?DEFAULT_MAX_BYTES;
        Clamped ->
            case application:get_env(yuzu_gw, guardian_hold_max_bytes) of
                undefined when Clamped =:= MinBytes, trunc(Limit * ?MEMORY_FRACTION) < MinBytes ->
                    logger:warning("Guardian hold byte budget raised to its ~b byte minimum (default ~b): "
                                   "0.15 of the ~b byte memory limit is below it, so the hold can be "
                                   "more than 0.15 of the memory; give the gateway more memory or "
                                   "set guardian_hold_max_bytes", [Clamped, ?DEFAULT_MAX_BYTES, Limit]);
                undefined ->
                    logger:info("Guardian hold byte budget clamped to ~b bytes (default ~b): "
                                "0.15 of the ~b byte memory limit; set guardian_hold_max_bytes "
                                "to choose another", [Clamped, ?DEFAULT_MAX_BYTES, Limit]);
                _ ->
                    ok
            end,
            Clamped
    end.

%% @doc Delete the table (a test cleanup; production never deletes it).
-spec delete_table() -> ok.
delete_table() ->
    case ets:whereis(?TABLE) of
        undefined -> ok;
        _ -> true = ets:delete(?TABLE), _ = persistent_term:erase(?FRAME_KEY), ok
    end.

%%--------------------------------------------------------------------
%% Admission and removal
%%--------------------------------------------------------------------

%% @doc admit/3 stamped with the current monotonic time.
-spec admit(term(), term()) -> {ok, pos_integer()} | {error, refusal()}.
admit(AgentId, Frame) ->
    admit(AgentId, Frame, erlang:monotonic_time(millisecond)).

%% @doc Store Frame for AgentId, admitted at NowMs. See the module doc.
-spec admit(term(), term(), integer()) -> {ok, pos_integer()} | {error, refusal()}.
admit(AgentId, Frame, NowMs) when is_integer(NowMs) ->
    try ets:lookup(?TABLE, meta) of
        [{meta, A, Max, MaxBytes, PerAgent, _Ttl}] ->
            case too_large(Frame) of
                true  -> {error, too_large};
                false -> do_admit(A, Max, MaxBytes, PerAgent, AgentId, Frame, NowMs)
            end;
        [] ->
            {error, unavailable}
    catch
        error:badarg -> {error, unavailable}
    end.

do_admit(A, Max, MaxBytes, PerAgent, AgentId, Frame, NowMs) ->
    Bytes = frame_bytes(Frame),
    AgentKey = {agent, AgentId},
    %% The agent's entry count and byte total move in ONE atomic update, so a
    %% concurrent release never sees one without the other.
    [AgentN, AgentB] = ets:update_counter(?TABLE, AgentKey, [{2, 1}, {3, Bytes}],
                                          {AgentKey, 0, 0}),
    case AgentN > PerAgent orelse AgentB > agent_bytes_limit(MaxBytes) of
        true ->
            agent_release(AgentId, Bytes),
            {error, agent_full};
        false ->
            case atomics:add_get(A, ?I_COUNT, 1) > Max of
                true ->
                    atomics:sub(A, ?I_COUNT, 1),
                    agent_release(AgentId, Bytes),
                    {error, queue_full};
                false ->
                    case atomics:add_get(A, ?I_BYTES, Bytes) > MaxBytes of
                        true ->
                            atomics:sub(A, ?I_BYTES, Bytes),
                            atomics:sub(A, ?I_COUNT, 1),
                            agent_release(AgentId, Bytes),
                            {error, bytes_full};
                        false ->
                            Seq = atomics:add_get(A, ?I_SEQ, 1),
                            true = ets:insert(?TABLE, {Seq, AgentId, Frame, Bytes, NowMs, 0, false}),
                            {ok, Seq}
                    end
            end
    end.

%% @doc Mark the entry in flight and return it. The entry stays held. `gone'
%% when no such entry exists.
-spec take(pos_integer()) -> {ok, entry()} | gone.
take(Seq) ->
    case ets:lookup(?TABLE, Seq) of
        [{Seq, _, _, _, _, _, _} = Row] ->
            _ = ets:update_element(?TABLE, Seq, {7, true}),
            {ok, row_entry(setelement(7, Row, true))};
        [] ->
            gone
    end.

%% @doc Clear the in-flight mark and record Attempts: the entry is to be sent
%% again. `gone' when the entry no longer exists.
-spec release(pos_integer(), non_neg_integer()) -> ok | gone.
release(Seq, Attempts) when is_integer(Attempts), Attempts >= 0 ->
    case ets:update_element(?TABLE, Seq, [{6, Attempts}, {7, false}]) of
        true  -> ok;
        false -> gone
    end.

%% @doc Remove the entry and free its bounds. Idempotent: the bounds are freed
%% only by the call that removes the row.
-spec delete(pos_integer()) -> ok.
delete(Seq) ->
    case ets:take(?TABLE, Seq) of
        [{Seq, AgentId, _Frame, Bytes, _, _, _}] ->
            [{meta, A, _, _, _, _}] = ets:lookup(?TABLE, meta),
            atomics:sub(A, ?I_BYTES, Bytes),
            atomics:sub(A, ?I_COUNT, 1),
            agent_release(AgentId, Bytes),
            ok;
        [] ->
            ok
    end.

%%--------------------------------------------------------------------
%% Reads
%%--------------------------------------------------------------------

%% @doc Every held entry in admission order (per-agent order preserved). Copies
%% every held frame to the caller's heap: for a recovery, never a hot path.
-spec scan() -> [entry()].
scan() ->
    Rows = ets:select(?TABLE, [{{'$1', '_', '_', '_', '_', '_', '_'},
                                [{is_integer, '$1'}], ['$_']}]),
    [row_entry(R) || R <- lists:keysort(1, Rows)].

%% @doc The oldest held entry (the lowest sequence number) without its frame:
%% `{Seq, AgentId, AdmittedMs, InFlight}', or `none' when nothing is held. For the
%% age gauge and the TTL sweep.
-spec oldest() -> none | {pos_integer(), term(), integer(), boolean()}.
oldest() ->
    try ets:first(?TABLE) of
        Seq when is_integer(Seq) ->
            case ets:lookup(?TABLE, Seq) of
                [{Seq, AgentId, _Frame, _Bytes, AdmittedMs, _Attempts, InFlight}] ->
                    {Seq, AgentId, AdmittedMs, InFlight};
                [] ->
                    none
            end;
        _ ->
            none
    catch
        error:badarg -> none
    end.

%% @doc The oldest held entry that is NOT in flight, same shape as oldest/0 (the
%% in-flight field is always false). For the TTL sweep: an entry whose send is still
%% out is skipped, not a place to stop, so one hung send cannot hold back the expiry
%% of every entry behind it.
-spec oldest_idle() -> none | {pos_integer(), term(), integer(), false}.
oldest_idle() ->
    try ets:select(?TABLE, [{{'$1', '$2', '_', '_', '$3', '_', false},
                             [{is_integer, '$1'}], [{{'$1', '$2', '$3', false}}]}], 1) of
        {[Entry], _Continuation} -> Entry;
        _                        -> none
    catch
        error:badarg -> none
    end.

%% @doc The node-wide entry count and frame byte total.
-spec counts() -> #{count := non_neg_integer(), bytes := non_neg_integer()}.
counts() ->
    case ets:lookup(?TABLE, meta) of
        [{meta, A, _, _, _, _}] ->
            #{count => atomics:get(A, ?I_COUNT), bytes => atomics:get(A, ?I_BYTES)};
        [] ->
            #{count => 0, bytes => 0}
    end.

%% @doc The number of entries held for AgentId.
-spec agent_count(term()) -> non_neg_integer().
agent_count(AgentId) ->
    case ets:lookup(?TABLE, {agent, AgentId}) of
        [{_, N, _}] -> N;
        [] -> 0
    end.

%% @doc The frame bytes held for AgentId.
-spec agent_bytes(term()) -> non_neg_integer().
agent_bytes(AgentId) ->
    case ets:lookup(?TABLE, {agent, AgentId}) of
        [{_, _, B}] -> B;
        [] -> 0
    end.

%% @doc The largest payload, in bytes, a frame may carry (128 KiB).
-spec max_payload_bytes() -> pos_integer().
max_payload_bytes() -> ?MAX_PAYLOAD_BYTES.

%% @doc The largest encoded frame, in bytes, as a whole (128 KiB plus a 4 KiB allowance for
%% the wrapper).
-spec max_frame_bytes() -> pos_integer().
max_frame_bytes() -> ?MAX_PAYLOAD_BYTES + ?FRAME_ALLOWANCE_BYTES.

%% @doc One agent's byte bound for a node-wide byte budget of MaxBytes.
-spec agent_bytes_limit(pos_integer()) -> pos_integer().
agent_bytes_limit(MaxBytes) ->
    max(?AGENT_BYTES_FLOOR, MaxBytes div ?AGENT_BYTES_DIVISOR).

%% @doc The bounds in force on the existing table, or the defaults when there is
%% none.
-spec limits() -> limits().
limits() ->
    try ets:lookup(?TABLE, meta) of
        [{meta, _, Max, MaxBytes, PerAgent, Ttl}] ->
            #{max => Max, max_bytes => MaxBytes, max_per_agent => PerAgent, ttl_ms => Ttl};
        [] ->
            default_limits()
    catch
        error:badarg -> default_limits()
    end.

%% @doc The hold time to live in milliseconds.
-spec ttl_ms() -> pos_integer().
ttl_ms() ->
    #{ttl_ms := Ttl} = limits(),
    Ttl.

%% @doc Whether an entry admitted at AdmittedMs has been held for the whole TTL
%% by NowMs.
-spec expired(integer(), integer()) -> boolean().
expired(AdmittedMs, NowMs) ->
    NowMs - AdmittedMs >= ttl_ms().

%% @doc The bytes a frame counts against the byte bound: the external size of
%% the whole frame, whatever fields it carries.
-spec frame_bytes(term()) -> non_neg_integer().
frame_bytes(Frame) -> erlang:external_size(Frame).

%%%===================================================================
%%% Internal
%%%===================================================================

%% A frame is too large when its payload is over the payload cap or the frame as a whole is
%% over the cap plus the allowance.
too_large(Frame) ->
    payload_bytes(Frame) > ?MAX_PAYLOAD_BYTES orelse
        frame_bytes(Frame) > persistent_term:get(?FRAME_KEY, ?MAX_PAYLOAD_BYTES + ?FRAME_ALLOWANCE_BYTES).

%% The byte length of the frame's `payload' field (atom or binary key), 0 when the frame
%% has none or it is not a binary (the whole frame is still counted by frame_bytes/1).
payload_bytes(#{payload := P}) when is_binary(P) -> byte_size(P);
payload_bytes(#{<<"payload">> := P}) when is_binary(P) -> byte_size(P);
payload_bytes(_Frame) -> 0.

default_limits() ->
    #{max => ?DEFAULT_MAX, max_bytes => ?DEFAULT_MAX_BYTES,
      max_per_agent => ?DEFAULT_MAX_PER_AGENT, ttl_ms => ?DEFAULT_TTL_MS}.

row_entry({Seq, AgentId, Frame, Bytes, AdmittedMs, Attempts, InFlight}) ->
    #{seq => Seq, agent => AgentId, frame => Frame, bytes => Bytes,
      admitted_ms => AdmittedMs, attempts => Attempts, in_flight => InFlight}.

%% Give back one entry and Bytes of the agent's share; remove the row only if its
%% count is 0 at that instant (select_delete is atomic per object, so a concurrent
%% admission that has already raised it keeps the row).
agent_release(AgentId, Bytes) ->
    AgentKey = {agent, AgentId},
    case ets:update_counter(?TABLE, AgentKey, [{2, -1}, {3, -Bytes}], {AgentKey, 1, Bytes}) of
        [0, _] -> _ = ets:select_delete(?TABLE, [{{AgentKey, 0, '_'}, [], [true]}]), ok;
        _ -> ok
    end.
