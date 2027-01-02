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
%%%   A third bound is the peer's (#10803, `peer_full'): the entries of one source
%%%   address, the text the session stamps on the entry (never a field of a frame), may take at most
%%%   1/guardian_hold_peer_divisor of the entry cap and of the byte budget, never less than two
%%%   replay tails. `peer_key/1' is the bucket (IPv4 as is, IPv6 by /64, none for an unknown or
%%%   unparseable address, which is not bounded). The order is agent, peer, node; a refusal gives
%%%   back every earlier reservation, and `delete/1' gives the share back by the key of the entry's
%%%   own stored peer. Divisor 1 turns it off and takes no peer counter at all.
%%%   A frame marked `output' = `ack1' (its agent keeps a copy, #11101) is admitted only
%%%   while the node's and its peer's totals stay within HALF of those bounds (entries and
%%%   bytes, held frames of both kinds counted); the per agent bounds are not halved.
%%%   A refusal NEVER evicts or alters a held entry and leaves every counter as it
%%%   found it. The bounds are reserved with atomic counters before the row is
%%%   written, so the stored totals never exceed a bound; under concurrent
%%%   admission a refusal may come marginally early (a concurrent admission that
%%%   is itself about to be refused briefly holds a reservation). Nothing here takes a
%%%   lock: admissions and deletes run concurrently. A process killed in the middle of one
%%%   is found and repaired by `settle/0' (see "The counters" below): the counters never
%%%   stay wrong.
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
%%% Owed rows (#10803). The same table holds one row per agent that the
%%% gateway owes a replay of its reports. A row is the tuple `{{owed, AgentId}, State,
%%% Session, Peer, Gen, SinceMs, Rounds, NotBeforeMs, HoldId, HoldMs, HoldAcked, AskId,
%%% AskMs, AskGen, Unanswered, LastRoundMs}' and carries every per-agent fact, so a restart
%%% of the upstream process needs no adoption step. The states are `owed' (the agent has
%%% reports the gateway gave up on), `asked' (a replay is out), `settled' (the last round
%%% was confirmed complete; backoff memory only) and `no_custody' (the agent answered a
%%% signal with a failure: it keeps no copy). Rows live beside the held entries, so they
%%% survive a restart of the upstream process like them, and their keys are tuples that no
%%% entry, agent or meta row has, so no scan of the entries sees one.
%%%
%%% EVERY change of a row is a compare-and-swap of the WHOLE old row (`ets:select_replace/2'
%%% on the exact object read) and EVERY delete is a delete of the exact row read
%%% (`delete_owed/1'): the marks come from two kinds of process (the agent's own session
%%% at admission and the upstream process at a give-up), and a decision made on an earlier
%%% reading must never undo a later one. A mark raises `Gen' by one, so a row re-marked
%%% after it was read is a different row and a delete of the old reading removes nothing.
%%% There is no unconditional delete and no per-field update. The counts and the oldest
%%% age are read from the rows (`select_count/2'), never kept in a counter that a kill
%%% between a write and its update could leave short for the life of the node.
%%%
%%% The rules (#10803): `mark_owed/2,3' and `mark/4' create a row `owed', raise `Gen' of
%%% a row that is `owed' or `asked' (the counted tail of a round that is out is kept), and
%%% return a `settled' row to `owed'. Within 20 minutes of its last round that is the same
%%% episode (Rounds + 1, held back until now plus `backoff_ms/1', SinceMs kept); later it is
%%% a new one. `ask/3' asks an `owed' agent to replay (the row becomes `asked' and carries
%%% the ask's id and Gen). The agent's answers apply by that id: `done/4' settles the round if
%%% no report was given up meanwhile and otherwise returns the row to `owed' with a longer
%%% backoff, `release_ask/3' returns it (`busy', a session not streaming), `ask_timeout/3' is
%%% the tick's timeout (Unanswered + 1, never a delete) and `no_custody/3' ends all asking for
%%% an agent that keeps no copy, only on a failure that names the row's current hold or ask id
%%% (`no_custody/1' is the unconditional form, for a test). `stamp_hold/3' and `ack_hold/2' keep the current hold id and
%%% whether the agent answered it. A delivered report does NOT touch Rounds (#10803, UP-18:
%%% the reset let a partial admission pin the backoff at its first step); Rounds is forgotten only
%%% when a `settled' row is swept. `sweep_owed/1' deletes a `settled' row whose last round is 30 minutes
%%% old. The gauges' counts (`owed_count/0' is owed + asked, `asked_count/0' is the
%%% replays out) are read from the rows. All times are the caller's monotonic milliseconds,
%%% so a wall clock step cannot move a row.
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
%%%                                clamped, and one below 8 MiB is raised to 8 MiB with a
%%%                                warning (floored_env/5), not replaced by the default
%%%   guardian_hold_max_per_agent  entries per agent         512      (384 .. 10000)
%%%                                the lowest is one replay tail: a lower value is raised to 384
%%%                                at start with a warning (floored_env/5), not replaced by the
%%%                                default
%%%   guardian_hold_ttl_ms         hold time to live         600000   (10000 .. 600000)
%%%   guardian_hold_peer_divisor   one address's share: 1/N   4        (1 .. 16; 1 = no bound)
%%%
%%% Table layout (an `ordered_set', so the lowest sequence number, the oldest held
%%% entry, is `ets:first/1' and `oldest/0' reads it without copying a frame):
%%% `{Seq, AgentId, Frame, Bytes, AdmittedMs, Attempts, InFlight, Session, Peer}' per entry (Session and Peer
%%% are the agent's session id and peer address, stamped at admission by the session that
%%% held the frame: a later give-up of the entry names them, #10803), `{{agent, AgentId}, Count, Bytes}' per agent
%%% that holds entries (both counters move in one atomic update), `{{peer, PeerKey}, Count, Bytes}' per peer
%%% bucket that holds entries, one `{peer_cfg, Divisor}' row, and one `{meta, Atomics, Max, MaxBytes, MaxPerAgent, TtlMs}' row.
%%% The atomics hold the node-wide entry count, the byte total and the sequence.
%%%
%%% The counters (K4). The node's count and bytes, and every `{agent, _}' and `{peer, _}' row, are
%%% changed in several steps by the process that admits or deletes. Each admit and delete writes a
%%% reservation row `{{resv, Pid}}' before its first step and removes it after its last: the row
%%% says "this process may have a counter half changed" and costs two ETS operations and no lock.
%%% In normal operation an admit or a delete never waits. It waits only while a repair has the gate
%%% up (below), which follows a kill in the middle of an operation or an exception in one: the
%%% repair is a recount of every row, measured at 164 to 252 ms at 250,000 rows, and an admit or
%%% a delete that arrives meanwhile waits for it. A clean `settle/0' takes no gate. The reservation rows and the gate row live in a second public named table,
%%% `yuzu_gw_guardian_resv' (a `set', created beside the hold table by the same owner): in the
%%% hold table's own tree their churn (one insert and one delete per operation, every process
%%% on the same key range) cost a third of the throughput at 5,000 concurrent admitters. A reservation whose process is dead is a kill inside that span; an exception inside it leaves
%%% a reservation under a marker key that is never alive, which a repair treats the same way. `settle/0' (the
%%% upstream process calls it at start and on its tick) finds such a row, puts a gate row
%%% `{gate, Pid}' up (an admit or a delete that finds the gate takes its reservation back and
%%% waits until it is gone), waits for the live reservations to end, sets the node, agent and peer
%%% counters from the rows (every row is a held entry, and nothing else is changing a counter)
%%% and removes the dead reservations. The repair is exact because nothing runs beside it, and
%%% idempotent: a repairer that is killed leaves the same dead reservations for the next one.
%%% Recording the steps instead cannot be exact: a kill between a step and its record leaves a
%%% step nobody can classify, and ETS has no write that spans two objects. A recount scans every
%%% entry once (about 0.2 s at 250,000 entries over 25,000 agents) and only happens after a kill
%%% inside the span. The upstream's accepted count and wake-up cast run inside the same span (`admit_with/5'), so a kill between the row and the cast is a kill the repair sees, and the upstream indexes the row the queue lacks after it. A pid is reused only after about 2^28 processes have been spawned on the
%%% node, so a dead reservation is found long before its pid names another process.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_guardian_store).

-export([settle/0, settle_marked/0, note_peerless/1, peerless_count/0, peerless_causes/0, peer_key/1, peer_limits/0, peer_count/1, peer_bytes/1, ensure_table/0, ensure_table/1, ensure_table/2, delete_table/0, admit/2, admit/3, admit/4, admit_with/5, origin/1, take/1, release/2, delete/1,
         mark_owed/2, mark_owed/3, mark/4, stamp_hold/3, ack_hold/2, ask/3, done/4, release_ask/3,
         ask_timeout/3, no_custody/1, no_custody/3, delete_owed/1, replace_row/4, adopt_row/3, rebind/4, owed/1,
         owed_count/0, owed_oldest_ms/0, owed_ready/2, owed_rows/0, no_custody_rows/0, asked_rows/0, asked_count/0,
         unanswered_count/0, no_custody_count/0,
         last_seq/0, sweep_owed/1, backoff_ms/1, note_upstream_ok/1, upstream_ok_ms/0,
         frame/1, scan/0, scan_index/0, scan_index/1, oldest/0, oldest_idle/0, counts/0, agent_count/1, agent_bytes/1, agent_bytes_limit/1, default_max_bytes/1, max_payload_bytes/0, max_frame_bytes/0, limits/0, ttl_ms/0, expired/2, frame_bytes/1]).

-export_type([entry/0, refusal/0, limits/0, owed_state/0, owed_row/0, owed_tuple/0, origin/0]).

-define(TABLE, yuzu_gw_guardian_hold).
%% The reservation and gate rows live in a table of their own (see "The counters").
-define(RESV, yuzu_gw_guardian_resv).
%% The key of the one row that says a repair has the counters (see "The counters" in the module
%% doc), and how long a repair waits for live reservations before it leaves for the next tick.
-define(GATE, gate).
-define(DRAIN_MS, 100).

-define(DEFAULT_MAX, 250000).
-define(DEFAULT_MAX_BYTES, 268435456).          %% 256 MiB
-define(DEFAULT_MAX_PER_AGENT, 512).
%% The share one peer address may hold of the hold: 1/Divisor of the byte budget and of the entry
%% cap (never below two replay tails), 1 = no bound (#10803).
-define(DEFAULT_PEER_DIVISOR, 4).
-define(MAX_PEER_DIVISOR, 16).
%% The lowest valid guardian_hold_max_bytes (8 MiB), and the least the default is clamped to.
-define(MIN_MAX_BYTES, 8388608).
%% The largest payload a frame may carry (128 KiB), the same bound and unit as the
%% agent's resend tail. Above it a frame is refused as `too_large'.
-define(MAX_PAYLOAD_BYTES, yuzu_gw_guardian_constants:report_cap_bytes()).
%% The whole encoded frame may be this much over the payload cap (4 KiB): the wrapper of a
%% real frame is 168 bytes (measured), so a frame at the payload cap always fits.
-define(FRAME_ALLOWANCE_BYTES, yuzu_gw_guardian_constants:frame_allowance_bytes()).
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
-define(DEFAULT_TTL_MS, yuzu_gw_guardian_constants:hold_ttl_ms()).

-define(I_COUNT, 1).
-define(I_BYTES, 2).
-define(I_SEQ, 3).
%% The monotonic ms of the last upstream call that succeeded and is not the upstream process's
%% own (a heartbeat flush: the buffer cannot reach that process's state), or ?NEVER.
-define(I_HEALTH, 4).
%% "Never": the atomic starts at 0, and a monotonic reading is usually negative, so 0 would
%% read as a recent success for ever. The slot is set to this at creation.
-define(NEVER, -(1 bsl 62)).

%% Owed rows (#10803; see the module doc).
%% A re-mark within this long of the last replay is the same episode: the replay did
%% not settle the agent, so the backoff grows.
-define(OWED_EPISODE_MS, 1200000).                %% 20 minutes
%% The backoff after Rounds failed replays is 30 s * 2^Rounds, never over 10 minutes (the
%% cap is lower than the 30 minutes it was: #10803, a device that climbed is asked at most
%% 10 minutes late once the server is back). The constants are yuzu_gw_guardian_constants'.
-define(BACKOFF_BASE_MS, yuzu_gw_guardian_constants:backoff_base_ms()).
-define(BACKOFF_MAX_MS, yuzu_gw_guardian_constants:backoff_max_ms()).
%% A `settled' row whose last round began this long ago is deleted by sweep_owed/1.
-define(SETTLED_IDLE_MS, 1800000).                %% 30 minutes
%% The next ask after a timeout is never more than this far off (row 8).
-define(TIMEOUT_BACKOFF_MAX_MS, 300000).
%% Rounds without an answer after which an agent is shown in the unanswered gauge.
-define(UNANSWERED_FLAG, 3).
%% The fields of an owed row after its key, in tuple order (the map the reads return).
-define(OWED_FIELDS, [state, session, peer, gen, since_ms, rounds, not_before_ms, hold_id,
                      hold_ms, hold_acked, ask_id, ask_ms, ask_gen, unanswered, last_round_ms]).

-type entry() :: #{seq := pos_integer(), agent := term(), frame := term(),
                   bytes := non_neg_integer(), admitted_ms := integer(),
                   attempts := non_neg_integer(), in_flight := boolean(),
                   session := term(), peer := term()}.
%% Where a give-up comes from: the session id and peer address stamped on the entry (or
%% held by the session that is giving up), and which side makes the give-up: `session' (the
%% agent's own session process, at an admission refusal) or `upstream' (the upstream process
%% later, for an entry it held). Missing keys read as `undefined' (an entry admitted without
%% a session, as the tests do) and `upstream'. `from' is for the log and the tests: no decision
%% reads it, because the registry decides a row of another session for both sides.
-type origin() :: #{session => term(), peer => term(), from => session | upstream}.
-type owed_state() :: owed | asked | settled | no_custody.
%% The owed row of an agent, as owed/1 reads it (stored as the tuple of the module doc).
-type owed_row() :: #{agent := term(), state := owed_state(), session := term(), peer := term(),
                      gen := pos_integer(), since_ms := integer(), rounds := non_neg_integer(),
                      not_before_ms := integer(), hold_id := undefined | binary(),
                      hold_ms := undefined | integer(), hold_acked := boolean(),
                      ask_id := undefined | binary(), ask_ms := undefined | integer(),
                      ask_gen := undefined | pos_integer(), unanswered := non_neg_integer(),
                      last_round_ms := undefined | integer()}.
%% A row as the table holds it; only this module reads inside it.
-opaque owed_tuple() :: tuple().
%% `unavailable' is returned when the table does not exist (the supervisor has not
%% created it); the caller gives it up like any other refusal: `unavailable' is counted lost, and
%% every other refusal here is counted returned (yuzu_gw_guardian:give_up/4).
-type refusal() :: queue_full | bytes_full | agent_full | peer_full | too_large | unavailable.
%% The bucket of a peer address: IPv4 as it is, IPv6 cut to its /64, `none' when it has none.
-type peer_key() :: none | {v4, {byte(), byte(), byte(), byte()}}
                  | {v6, {0..65535, 0..65535, 0..65535, 0..65535}}.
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
%% budget; `min_max_per_agent' replaces the 384 lowest valid per-agent cap (one replay tail);
%% `max_frame_bytes' replaces the whole-frame bound (128 KiB plus 4 KiB), so a test
%% of the byte bounds can hold large frames. delete_table/0 removes the second one.
-spec ensure_table(fun(() -> non_neg_integer() | undefined),
                   #{min_max_bytes => pos_integer(), min_max_per_agent => pos_integer(),
                     max_frame_bytes => pos_integer()}) -> ok.
ensure_table(MemoryFun, Options) when is_function(MemoryFun, 0), is_map(Options) ->
    MinBytes = maps:get(min_max_bytes, Options, ?MIN_MAX_BYTES),
    MinPerAgent = maps:get(min_max_per_agent, Options,
                           yuzu_gw_guardian_constants:min_per_agent_entries()),
    case maps:find(max_frame_bytes, Options) of
        {ok, FrameMax} -> persistent_term:put(?FRAME_KEY, FrameMax);
        error          -> ok
    end,
    case ets:whereis(?TABLE) of
        undefined ->
            ?TABLE = ets:new(?TABLE, [named_table, public, ordered_set, {read_concurrency, true},
                                      {write_concurrency, true}]),
            Atomics = atomics:new(4, [{signed, true}]),
            ok = atomics:put(Atomics, ?I_HEALTH, ?NEVER),
            Max = yuzu_gw_env:env_int(guardian_hold_max, ?DEFAULT_MAX, 1000, 1000000),
            Default = default_max_bytes_logged(MemoryFun, MinBytes),
            %% env_int/4 returns Default for an unset or invalid key, so only a valid
            %% explicit value escapes the clamp.
            MaxBytes = max_bytes_limit(Default, MinBytes),
            PerAgent = per_agent_limit(MinPerAgent),
            Ttl = yuzu_gw_env:env_int(guardian_hold_ttl_ms, ?DEFAULT_TTL_MS, 10000, 600000),
            true = ets:insert(?TABLE, {meta, Atomics, Max, MaxBytes, PerAgent, Ttl}),
            %% The per-peer share's divisor, read once like every other bound (#10803):
            %% 1 turns the bound off, and then no peer counter is ever taken.
            Divisor = yuzu_gw_env:env_int(guardian_hold_peer_divisor, ?DEFAULT_PEER_DIVISOR,
                                          1, ?MAX_PEER_DIVISOR),
            true = ets:insert(?TABLE, {peer_cfg, Divisor}),
            ensure_resv_table();
        _ ->
            ensure_resv_table()
    end.

%% The table of reservation and gate rows (see "The counters"): created with the hold table by
%% the same owner, and here too when only the hold table is there, so no operation finds it missing.
ensure_resv_table() ->
    case ets:whereis(?RESV) of
        undefined ->
            ?RESV = ets:new(?RESV, [named_table, public, set, {read_concurrency, true},
                                    {write_concurrency, true}]),
            ok;
        _ ->
            ok
    end.

%% The one rule for a bound that has a floor (#10803): a positive integer BELOW the
%% floor is RAISED to it, with a warning that names the key, the value and the floor; the operator
%% asked for "small", and small is the floor, never the (much larger) default. Anything else out of
%% range, a value above the top, or not a positive integer, is env_int/4's generic refusal and the
%% default. Used by the byte budget (8 MiB) and the per-agent cap (one replay tail, 384).
floored_env(Key, Default, Min, Max, Why) ->
    case application:get_env(yuzu_gw, Key) of
        {ok, Low} when is_integer(Low), Low >= 1, Low < Min ->
            logger:warning("Invalid ~s value ~b: it is below the minimum of ~b~s; "
                           "using ~b", [Key, Low, Min, Why, Min]),
            Min;
        _ ->
            yuzu_gw_env:env_int(Key, Default, Min, Max)
    end.

%% The byte budget: an integer in MinBytes..1 GiB. Below the minimum (8 MiB) it is raised to it,
%% on any memory limit (the default is only for an unset or invalid key).
max_bytes_limit(Default, MinBytes) ->
    floored_env(guardian_hold_max_bytes, Default, MinBytes, 1073741824, "").

%% The per-agent entry cap: an integer in MinPerAgent..10000. A value below the minimum (one replay
%% tail) is raised to it: with less a replay round could not be admitted whole, the agent would be
%% asked again and again, and the newest reports (the ones that never land) are the ones that
%% matter (#10803, UP-18).
per_agent_limit(MinPerAgent) ->
    floored_env(guardian_hold_max_per_agent, ?DEFAULT_MAX_PER_AGENT, MinPerAgent, 10000,
                " (one replay tail, so a replay of an agent's reports can be admitted whole)").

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
        _ -> _ = catch ets:delete(?RESV), true = ets:delete(?TABLE),
             _ = persistent_term:erase(?FRAME_KEY), ok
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
    admit(AgentId, Frame, #{}, NowMs).

%% @doc admit/3 for a frame held for the session and peer of Origin (see origin()): the
%% entry carries them, so a later give-up of it can say which session it belonged to.
-spec admit(term(), term(), origin(), integer()) -> {ok, pos_integer()} | {error, refusal()}.
admit(AgentId, Frame, Origin, NowMs) when is_map(Origin), is_integer(NowMs) ->
    admit_with(AgentId, Frame, Origin, NowMs, fun(_Seq) -> ok end).

%% @doc admit/4, and Held is called with the sequence number of an admitted entry INSIDE the
%% admit's reservation (see "The counters"), after the row is written and before the reservation
%% is removed. The caller's own follow-up to an admit (the upstream's accepted count and its
%% wake-up cast, yuzu_gw_upstream:forward_guardian_message/3) goes there, so a kill between
%% the row and that follow-up leaves a dead reservation and the next settle/0 repairs it,
%% where a kill after admit/4 has returned leaves nothing for anything to find: a held row the
%% upstream never indexed. An exception from Held takes the same path as one from the admit. It
%% is not called for a refusal. Keep it short and never make a call in it that waits.
-spec admit_with(term(), term(), origin(), integer(), fun((pos_integer()) -> term())) ->
          {ok, pos_integer()} | {error, refusal()}.
admit_with(AgentId, Frame, Origin, NowMs, Held)
  when is_map(Origin), is_integer(NowMs), is_function(Held, 1) ->
    try ets:lookup(?TABLE, meta) of
        [{meta, A, Max, MaxBytes, PerAgent, _Ttl}] ->
            case too_large(Frame) of
                true  -> {error, too_large};
                false -> section(admit_reserved,
                                 fun() ->
                                     case do_admit(A, Max, MaxBytes, PerAgent, AgentId, Frame,
                                                   Origin, NowMs) of
                                         {ok, Seq} = Ok ->
                                             _ = Held(Seq),
                                             fault(admit_woken),
                                             Ok;
                                         {error, _} = Refused ->
                                             Refused
                                     end
                                 end)
            end;
        [] ->
            {error, unavailable}
    catch
        error:badarg -> {error, unavailable}
    end.

do_admit(A, Max, MaxBytes, PerAgent, AgentId, Frame, Origin, NowMs) ->
    %% A frame whose agent keeps a copy (`ack1', #11101) may fill only half of the node's and the
    %% peer's bounds: it can be sent again, so its resends never take the room of a report from an
    %% agent that keeps none. The agent's own bounds are not halved.
    Share = share_of(Frame),
    Bytes = frame_bytes(Frame),
    AgentKey = {agent, AgentId},
    %% The agent's entry count and byte total move in ONE atomic update, so a
    %% concurrent release never sees one without the other.
    [AgentN, AgentB] = ets:update_counter(?TABLE, AgentKey, [{2, 1}, {3, Bytes}],
                                          {AgentKey, 0, 0}),
    fault(admit_agent),
    case AgentN > PerAgent orelse AgentB > agent_bytes_limit(MaxBytes) of
        true ->
            fault(admit_refused),
            agent_release(AgentId, Bytes),
            {error, agent_full};
        false ->
            %% The order of the bounds is agent, peer, node: a refusal names the first one the
            %% frame is over and gives back every reservation made before it.
            case peer_reserve(Max, MaxBytes, maps:get(peer, Origin, undefined), Bytes, Share) of
                refused ->
                    fault(admit_refused),
                    agent_release(AgentId, Bytes),
                    {error, peer_full};
                {ok, PeerKey} ->
                    fault(admit_peer),
                    do_admit_node(A, Max div Share, MaxBytes div Share, AgentId, PeerKey, Bytes,
                                  Frame, Origin, NowMs)
            end
    end.

%% 2 for a frame marked for acknowledgement (either key shape), else 1.
share_of(#{output := Output}) -> share_of_marker(Output);
share_of(#{<<"output">> := Output}) -> share_of_marker(Output);
share_of(_Frame) -> 1.

share_of_marker(Output) ->
    case Output =:= yuzu_gw_guardian_constants:ack_marker() of
        true  -> 2;
        false -> 1
    end.

do_admit_node(A, Max, MaxBytes, AgentId, PeerKey, Bytes, Frame, Origin, NowMs) ->
    case atomics:add_get(A, ?I_COUNT, 1) > Max of
        true ->
            fault(admit_refused),
            atomics:sub(A, ?I_COUNT, 1),
            peer_unreserve(PeerKey, Bytes),
            agent_release(AgentId, Bytes),
            {error, queue_full};
        false ->
            fault(admit_count),
            case atomics:add_get(A, ?I_BYTES, Bytes) > MaxBytes of
                true ->
                    fault(admit_refused),
                    atomics:sub(A, ?I_BYTES, Bytes),
                    atomics:sub(A, ?I_COUNT, 1),
                    peer_unreserve(PeerKey, Bytes),
                    agent_release(AgentId, Bytes),
                    {error, bytes_full};
                false ->
                    fault(admit_bytes),
                    Seq = atomics:add_get(A, ?I_SEQ, 1),
                    true = ets:insert(?TABLE, {Seq, AgentId, Frame, Bytes, NowMs, 0, false,
                                               maps:get(session, Origin, undefined),
                                               maps:get(peer, Origin, undefined)}),
                    fault(admit_row),
                    {ok, Seq}
            end
    end.

%% @doc Mark the entry in flight and return it. The entry stays held. `gone'
%% when no such entry exists.
-spec take(pos_integer()) -> {ok, entry()} | gone.
take(Seq) ->
    case ets:lookup(?TABLE, Seq) of
        [{Seq, _, _, _, _, _, _, _, _} = Row] ->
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
    case meta_atomics() of
        undefined -> ok;
        A         -> section(delete_reserved, fun() -> do_delete(A, Seq) end)
    end.

do_delete(A, Seq) ->
    case ets:take(?TABLE, Seq) of
        [{Seq, AgentId, _Frame, Bytes, _, _, _, _, Peer}] ->
            fault(delete_taken),
            atomics:sub(A, ?I_BYTES, Bytes),
            fault(delete_bytes),
            atomics:sub(A, ?I_COUNT, 1),
            fault(delete_count),
            %% The peer share is given back by the key of the peer the entry was stored with,
            %% worked out again here: the key is a pure function of the stored text, so no
            %% second copy of it can drift from the one admission took.
            peer_unreserve(peer_taken(Peer), Bytes),
            fault(delete_peer),
            agent_release(AgentId, Bytes),
            fault(delete_agent),
            ok;
        [] ->
            ok
    end.

%% @doc The frame of the held entry Seq, as it was admitted.
-spec frame(pos_integer()) -> {ok, term()} | gone.
frame(Seq) ->
    try {ok, ets:lookup_element(?TABLE, Seq, 3)}
    catch
        error:badarg -> gone
    end.

%% @doc The session and peer stamped on the entry Seq, without its frame: what a give-up
%% of it says about where it came from. `gone' when the entry no longer exists.
-spec origin(pos_integer()) -> {ok, origin()} | gone.
origin(Seq) ->
    try ets:lookup_element(?TABLE, Seq, 8) of
        Session -> {ok, #{session => Session, peer => ets:lookup_element(?TABLE, Seq, 9)}}
    catch
        error:badarg -> gone
    end.

%%--------------------------------------------------------------------
%% Owed rows
%%--------------------------------------------------------------------

%% @doc The gateway owes AgentId a replay as of NowMs. No row: one is created in state
%% `owed' with Gen 1 and Rounds 0, ready at once. A row `owed': Gen + 1 and nothing else.
%% A row `asked' or `settled' goes back to `owed' (Gen + 1): within 20 minutes of its last
%% round it is the same episode (Rounds + 1, held back until NowMs + backoff_ms(Rounds +
%% 1), SinceMs kept); later it is a new one (Rounds 0, SinceMs NowMs, ready at once). A
%% row `no_custody' is left as it is (mark/4 says so, and the give-up counts the report lost). `ok'
%% without a table: nothing can be owed then.
-spec mark_owed(term(), integer()) -> ok.
mark_owed(AgentId, NowMs) when is_integer(NowMs) ->
    mark_owed(AgentId, #{}, NowMs).

%% @doc mark_owed/2 for a give-up that comes from Origin (see origin()). A row of ANOTHER
%% session than Origin's (both known and different) is not the give-up's to raise, whichever side
%% makes it: this call leaves the row as it is. From the upstream process the entry belonged to an
%% older session, and the newer session's row is what asks for the agent's copy; from the agent's own session (an
%% admission refusal) the session may be one a newer session has superseded and that still
%% streams, so it is not necessarily the live one (COD-04). The marker, yuzu_gw_guardian, reads
%% the registry for both and may then replace the row or keep it, replace_row/4 and adopt_row/3. A
%% row or an origin without a session id matches any.
-spec mark_owed(term(), origin(), integer()) -> ok.
mark_owed(AgentId, Origin, NowMs) when is_map(Origin), is_integer(NowMs) ->
    _ = mark(AgentId, Origin, NowMs, undefined),
    ok.

%% @doc The mark itself, for the writer that sends the first hold (yuzu_gw_guardian): HoldId
%% is minted by the caller BEFORE the swap (a row made or returned to `owed' carries it, with
%% HoldMs NowMs and HoldAcked false, so the caller's cast and the row agree on one id). With
%% HoldId `undefined' the row records no hold sent (mark_owed/2,3: the tick sends the first
%% one). Returns which change was made and the row as written: `created' (a new row),
%% `raised' (Gen + 1 of a row already `owed'), `returned' (an `asked' or `settled' row back to
%% `owed'), `no_custody' (the
%% row of the agent's own session says it keeps no copy: the caller counts the report lost,
%% #10803), `other_session' (see mark_owed/3) or `ignored' (no table); the last
%% three write nothing: `no_custody' and `ignored' return `none', and `other_session' returns the
%% other session's row AS IT WAS READ, so that a caller that decides the row should be replaced
%% can do it with replace_row/4 on exactly that row.
-spec mark(term(), origin(), integer(), undefined | binary()) ->
    {ok, created | raised | returned | other_session | no_custody | ignored,
     owed_row() | none}.
mark(AgentId, Origin, NowMs, HoldId) ->
    Key = {owed, AgentId},
    try ets:lookup(?TABLE, Key) of
        [] ->
            New = fresh(AgentId, Origin, NowMs, HoldId),
            case ets:insert_new(?TABLE, map_row(New)) of
                true  -> {ok, created, New};
                false -> mark(AgentId, Origin, NowMs, HoldId)
            end;
        [Old] ->
            case marked(row_map(Old), Origin, NowMs, HoldId) of
                no_custody ->
                    {ok, no_custody, none};
                other_session ->
                    {ok, other_session, row_map(Old)};
                {New, Event} ->
                    case cas_owed(Old, map_row(New)) of
                        true  -> {ok, Event, New};
                        false -> mark(AgentId, Origin, NowMs, HoldId)
                    end
            end
    catch
        error:badarg -> {ok, ignored, none}
    end.

%% @doc Replace Stale, the row mark/4 read and found to be another session's, by a fresh `owed'
%% row of the session and peer of Origin, carrying HoldId (the caller sends that first hold). It is a
%% compare-and-swap on the EXACT row that was read: `stale' (nothing written, no row made) when the
%% row has changed or gone since (a newer session marked its own, the tick moved it, or it was
%% raised), so a decision taken from a read of the registry and the row can never overwrite a row
%% it did not read. The caller decides what `stale' means (yuzu_gw_guardian reads again).
-spec replace_row(owed_row(), origin(), integer(), binary()) -> {ok, replaced, owed_row()} | stale.
replace_row(#{agent := AgentId} = Stale, Origin, NowMs, HoldId) when is_binary(HoldId) ->
    New = fresh(AgentId, Origin, NowMs, HoldId),
    try cas_owed(map_row(Stale), map_row(New)) of
        true  -> {ok, replaced, New};
        false -> stale
    catch
        error:badarg -> stale
    end.

%% @doc The agent has no session the registry can name, so nobody can say which of two sessions is
%% the older: the row Stale, another session's as mark/4 read it, is kept owed for whichever
%% session comes back, by taking it for NO session (the session is `undefined', which every
%% session fence treats as matching any) and counting one more report on it exactly as a mark of
%% its own session would (marked/3: an `owed' or `asked' row's Gen + 1, a `settled' one back to `owed'
%% with HoldId). Like replace_row/4 it is a compare-and-swap on the exact row that was read: `stale'
%% when it has changed. `no_custody' for a row that keeps no custody (left as it is: its proof is the old session's,
%% so the caller, yuzu_gw_guardian, replaces it by replace_row/4 with a fresh sessionless row when the
%% report is another session's, COD-R3-01). The row's hold
%% is no longer acknowledged (an `owed' or `asked' row's `hold_acked' goes back to false): the
%% acknowledgement was the old session's, so the session that takes the row is sent a hold on entry
%% (yuzu_gw_guardian_signal:hold_on_entry/2). Naming no
%% session, the row is nobody's stale one: whichever session comes back holds it on entry, where a
%% row still naming a session would first be taken over (rebind/4).
-spec adopt_row(owed_row(), integer(), binary()) ->
    {ok, raised | returned, owed_row()} | no_custody | stale.
adopt_row(#{} = Stale, NowMs, HoldId) when is_binary(HoldId) ->
    case marked(Stale, NowMs, HoldId) of
        no_custody ->
            no_custody;
        {New0, Event} ->
            %% No session now: a hold the agent acknowledged on the row's old session says nothing
            %% of whichever session takes it, which is sent a hold of its own on entry.
            New = New0#{session := undefined, hold_acked := false},
            try cas_owed(map_row(Stale), map_row(New)) of
                true  -> {ok, Event, New};
                false -> stale
            catch
                error:badarg -> stale
            end
    end.

%% @doc Give the row as it was read to the session Session (at Peer), which now holds the agent
%% (#11101): an agent with no acknowledgement since it started resends nothing by itself after a
%% reconnect, so a row that still owes a replay (`owed' or `asked') is kept, is the new session's,
%% and is asked again. Its hold id and acknowledgement were the old session's and are cleared (a late
%% `held' from that session matches no row; the new session is sent a hold of its own), and a round that was out goes back to `owed': AskFloor `true' when its replay
%% may have been written, so it is not asked again before the agent's replay floor has passed since
%% that ask, `false' when it was not. A `settled' or `no_custody' row owes nothing (a `no_custody'
%% proof is the old session's build) and is `deleted'. `stale' when the row changed or went since
%% the read.
-spec rebind(owed_row(), term(), term(), boolean()) -> {ok, owed_row()} | deleted | stale.
rebind(#{state := State} = Row, Session, Peer, AskFloor) when State =:= owed; State =:= asked ->
    Back = case Row of
               #{state := asked, ask_ms := AskMs, not_before_ms := Was} ->
                   NotBefore = case AskFloor of
                                   true  -> max(Was, AskMs + yuzu_gw_guardian_constants:replay_floor_ms());
                                   false -> Was
                               end,
                   Row#{state := owed, ask_id := undefined, ask_ms := undefined,
                        ask_gen := undefined, not_before_ms := NotBefore};
               _Owed ->
                   Row
           end,
    New = Back#{session := Session, peer := Peer, hold_id := yuzu_gw_guardian_signal:new_id(),
                hold_acked := false},
    try cas_owed(map_row(Row), map_row(New)) of
        true  -> {ok, New};
        false -> stale
    catch
        error:badarg -> stale
    end;
rebind(Row, _Session, _Peer, _AskFloor) ->
    case delete_owed(Row) of
        true  -> deleted;
        false -> stale
    end.

%% A new row, `owed' and ready now, for the session and peer of Origin; a hold sent now by its
%% writer is on it (HoldId `undefined': none was sent).
fresh(AgentId, Origin, NowMs, HoldId) ->
    #{agent => AgentId, state => owed, session => maps:get(session, Origin, undefined),
      peer => maps:get(peer, Origin, undefined), gen => 1,
      since_ms => NowMs, rounds => 0, not_before_ms => NowMs, hold_id => HoldId,
      hold_ms => hold_stamp(HoldId, NowMs), hold_acked => false, ask_id => undefined,
      ask_ms => undefined, ask_gen => undefined, unanswered => 0,
      last_round_ms => undefined}.

hold_stamp(undefined, _NowMs) -> undefined;
hold_stamp(_HoldId, NowMs)    -> NowMs.

%% Two sessions are the same one unless both are known and differ.
same_session(undefined, _) -> true;
same_session(_, undefined) -> true;
same_session(A, B)         -> A =:= B.

%% What a mark from Origin makes of the row as it was read: the change, `no_custody' (a row
%% that keeps no custody), or `other_session' (see mark_owed/3).
marked(#{session := RowSession} = Row, Origin, NowMs, HoldId) ->
    case same_session(RowSession, maps:get(session, Origin, undefined)) of
        true ->
            marked(Row, NowMs, HoldId);
        false ->
            %% Whichever side makes the give-up, another session's row is not this call's to
            %% replace: a session that a newer one superseded still streams and still admits
            %% reports, so "the refusing session is the live one" is not true of every
            %% session-origin give-up (COD-04). The registry decides it for both
            %% (yuzu_gw_guardian:owe_other_session/5), through replace_row/4 and adopt_row/3.
            other_session
    end.

%% What a mark makes of the row as it was read (the same session). A row that goes back to
%% `owed' carries the hold its writer sends now; a row that keeps no custody is left alone.
marked(#{state := owed, gen := Gen} = Row, _NowMs, _HoldId) ->
    {Row#{gen := Gen + 1}, raised};
marked(#{state := asked, gen := Gen} = Row, _NowMs, _HoldId) ->
    %% A round is out and its tail is counted: the mark only says the agent has one more
    %% report the gateway gave up on (done, answered with this Gen, would not cover it).
    {Row#{gen := Gen + 1}, raised};
marked(#{state := settled, gen := Gen, since_ms := Since, rounds := Rounds,
         last_round_ms := Last} = Row, NowMs, HoldId) ->
    Back = Row#{state := owed, gen := Gen + 1, ask_id := undefined, ask_ms := undefined,
                ask_gen := undefined, hold_id := HoldId, hold_ms := hold_stamp(HoldId, NowMs),
                hold_acked := false},
    case Last =/= undefined andalso NowMs - Last =< ?OWED_EPISODE_MS of
        true ->
            Next = Rounds + 1,
            {Back#{rounds := Next, not_before_ms := NowMs + backoff_ms(Next), since_ms := Since},
             returned};
        false ->
            {Back#{rounds := 0, not_before_ms := NowMs, since_ms := NowMs}, returned}
    end;
marked(#{state := no_custody}, _NowMs, _HoldId) ->
    no_custody.

%% @doc The backoff after Rounds failed replays: 30 s * 2^Rounds, at most 10 minutes.
-spec backoff_ms(non_neg_integer()) -> pos_integer().
backoff_ms(Rounds) when is_integer(Rounds), Rounds >= 0 ->
    %% The shift is bounded: 2^6 * 30 s is already past the cap (it is reached at Rounds 5).
    min(?BACKOFF_MAX_MS, ?BACKOFF_BASE_MS bsl min(Rounds, 6)).

%% @doc The agent is asked to replay, with id AskId, as of NowMs: an `owed' row becomes
%% `asked' (its tail is now counted), takes the id, AskMs NowMs and AskGen = Gen, and its
%% hold is no longer acknowledged (the agent's replay round ends its hold). The time
%% is also the round's (LastRoundMs, the start of the 20 minute episode). `gone' when there
%% is no row, `skip' for a row that is not `owed' (someone else moved it first). The row as it
%% stands after the swap comes back, so a caller that must undo its decision deletes exactly
%% that row (delete_owed/1) and not whatever is there by then.
-spec ask(term(), binary(), integer()) -> {ok, owed_row()} | skip | gone.
ask(AgentId, AskId, NowMs) when is_binary(AskId), is_integer(NowMs) ->
    update(AgentId, fun(#{state := owed, gen := Gen} = Row) ->
                            {write, Row#{state := asked, ask_id := AskId, ask_ms := NowMs,
                                         ask_gen := Gen, last_round_ms := NowMs,
                                         hold_acked := false}};
                       (_Row) ->
                            keep
                    end).

%% @doc The agent answered the replay with id AskId: `done' (#10803). An `asked' row
%% with that id, whose Gen is still the one the round was asked at, is `settled' (Unanswered
%% 0): the round covered everything. A row given up again since (Gen is higher) goes back to
%% `owed' with Rounds + 1 and the backoff, and the hold with id HoldId, which the caller
%% sends now, is on it. `skip' for any other row or id (a late answer to an earlier round,
%% a row that was never asked), `gone' with no row.
-spec done(term(), binary(), integer(), binary()) -> {ok, owed_row()} | skip | gone.
done(AgentId, AskId, NowMs, HoldId) when is_binary(AskId), is_integer(NowMs), is_binary(HoldId) ->
    update(AgentId, fun(#{state := asked, ask_id := Id, gen := Gen, ask_gen := Gen} = Row)
                          when Id =:= AskId ->
                            {write, Row#{state := settled, unanswered := 0, ask_id := undefined,
                                         ask_ms := undefined, ask_gen := undefined}};
                       (#{state := asked, ask_id := Id, rounds := Rounds} = Row)
                          when Id =:= AskId ->
                            Next = Rounds + 1,
                            {write, Row#{state := owed, rounds := Next,
                                         not_before_ms := NowMs + backoff_ms(Next),
                                         unanswered := 0, ask_id := undefined, ask_ms := undefined,
                                         ask_gen := undefined, hold_id := HoldId,
                                         hold_ms := NowMs, hold_acked := false}};
                       (_Row) ->
                            keep
                    end).

%% @doc The round with id AskId ends without a verdict on the agent: an `asked' row with that
%% id goes back to `owed', not to be asked before NotBeforeMs (`busy', #10803: now +
%% 30 s; a session that was not streaming, row 9: now + 5 s; `undefined' leaves the stamp as
%% it was). Rounds, Unanswered and the hold are untouched. `skip' for any other row or id.
-spec release_ask(term(), binary(), undefined | integer()) -> {ok, owed_row()} | skip | gone.
release_ask(AgentId, AskId, NotBeforeMs) when is_binary(AskId) ->
    update(AgentId, fun(#{state := asked, ask_id := Id, not_before_ms := Was} = Row)
                          when Id =:= AskId ->
                            {write, Row#{state := owed, ask_id := undefined, ask_ms := undefined,
                                         ask_gen := undefined,
                                         not_before_ms := case NotBeforeMs of
                                                              undefined -> Was;
                                                              _         -> NotBeforeMs
                                                          end}};
                       (_Row) ->
                            keep
                    end).

%% @doc The replay the row was read with got no answer in time (#10803, the tick):
%% that exact `asked' row goes back to `owed' with Unanswered + 1, not to be asked before
%% now + min(5 minutes, 30 s * 2^Unanswered) (Unanswered as it was), and the hold with id
%% HoldId, which the caller sends now. Never deleted. `stale' when the row changed or went
%% since the read.
-spec ask_timeout(owed_row() | none, integer(), binary()) -> {ok, owed_row()} | stale.
ask_timeout(#{state := asked, unanswered := U} = Row, NowMs, HoldId)
  when is_integer(NowMs), is_binary(HoldId) ->
    New = Row#{state := owed, unanswered := U + 1,
               not_before_ms := NowMs + min(?TIMEOUT_BACKOFF_MAX_MS,
                                            ?BACKOFF_BASE_MS bsl min(U, 6)),
               ask_id := undefined, ask_ms := undefined, ask_gen := undefined,
               hold_id := HoldId, hold_ms := NowMs, hold_acked := false},
    try cas_owed(map_row(Row), map_row(New)) of
        true  -> {ok, New};
        false -> stale
    catch
        error:badarg -> stale
    end;
ask_timeout(_NotAnAskedRow, _NowMs, _HoldId) ->
    stale.

%% @doc The agent answered a signal with a failure that says it keeps no copy of its reports
%% (#10803; the session decides by the reply's text, yuzu_gw_guardian_signal:reply/1):
%% there is nothing to ask. The row, in any state, becomes `no_custody' (nothing asks or holds
%% it again; it ends with the session) and its counted tail is gone. `no_custody/1' is
%% unconditional: for a caller that is itself the proof (a test, never a reply).
-spec no_custody(term()) -> {ok, owed_row()} | skip | gone.
no_custody(AgentId) ->
    update(AgentId, fun(Row) -> to_no_custody(Row) end).

%% @doc no_custody/1 for a reply: only when SignalId is the row's CURRENT hold id or ask id
%% and the row is Session's (a row of another session is that session's to answer for; either
%% side unknown matches, as for every session fence); a row that named no session is written
%% naming Session (COD-R01, see to_no_custody/2). The whole check and the write are ONE swap
%% of the row read, so an answer to a signal the row has since replaced, or one that crosses a
%% reconnect, changes nothing. `skip' for any other row, id or session, or a row that already is
%% `no_custody', `gone' with no row.
-spec no_custody(term(), binary(), term()) -> {ok, owed_row()} | skip | gone.
no_custody(AgentId, SignalId, Session) when is_binary(SignalId) ->
    update(AgentId, fun(#{session := RowSession, hold_id := HoldId, ask_id := AskId} = Row) ->
                            case same_session(RowSession, Session)
                                 andalso (SignalId =:= HoldId orelse SignalId =:= AskId) of
                                true  -> to_no_custody(Row, Session);
                                false -> keep
                            end
                    end).

%% The row that keeps no custody is the proving session's (COD-R01). A row that named no session
%% (adopt_row/3 made it) is taken for Session in the same swap, when Session is known: left
%% sessionless it matches every session's give-up (same_session/2), so a later session that never
%% answered would be told its reports are lost, until a session registers and drops it (rebind/4).
%% Bound, it also ends with Session (yuzu_gw_agent:release_owed_row/2), or by
%% the absence reaper, and another session's give-up is decided by the registry like any other
%% row's. A row that names a session keeps it; a proof from a session with no id binds nothing.
to_no_custody(#{state := no_custody}, _Session) ->
    keep;
to_no_custody(#{session := RowSession} = Row, Session) ->
    Bound = case RowSession of
                undefined -> Session;
                _         -> RowSession
            end,
    {write, to_no_custody_row(Row#{session := Bound})}.

%% The unconditional form's write: nothing asks or holds the row again.
to_no_custody(#{state := no_custody}) ->
    keep;
to_no_custody(Row) ->
    {write, to_no_custody_row(Row)}.

to_no_custody_row(Row) ->
    Row#{state := no_custody, ask_id := undefined, ask_ms := undefined, ask_gen := undefined}.

%% @doc The hold with id HoldId is being sent for the row as it was read (state `owed'): the
%% row takes HoldId and HoldMs NowMs, by a swap of exactly that row. `stale' when the row
%% changed or went since the read (the caller sends nothing: whoever changed it decides).
-spec stamp_hold(owed_row(), binary(), integer()) -> {ok, owed_row()} | stale.
stamp_hold(#{agent := _, state := owed} = Row, HoldId, NowMs)
  when is_binary(HoldId), is_integer(NowMs) ->
    New = Row#{hold_id := HoldId, hold_ms := NowMs},
    try cas_owed(map_row(Row), map_row(New)) of
        true  -> {ok, New};
        false -> stale
    catch
        error:badarg -> stale
    end.

%% @doc The agent answered the hold with id HoldId: an `owed' row whose current hold that is
%% becomes acknowledged. `skip' for any other row or id (a reply to an older hold, to a hold
%% of a round that has passed, or a row in another state: nothing changes), `gone' when there
%% is no row.
-spec ack_hold(term(), binary()) -> {ok, owed_row()} | skip | gone.
ack_hold(AgentId, HoldId) ->
    update(AgentId, fun(#{state := owed, hold_id := Id, hold_acked := false} = Row)
                          when Id =:= HoldId ->
                            {write, Row#{hold_acked := true}};
                       (_Row) ->
                            keep
                    end).

%% @doc Delete the row exactly as it was read (owed/1 or owed_rows/0): `true' when this
%% call removed it, `false' when the row had changed or gone (a mark since the read raised
%% its Gen), in which case nothing is deleted.
-spec delete_owed(owed_row() | owed_tuple() | none) -> boolean().
delete_owed(none) ->
    false;
delete_owed(#{agent := _} = Row) ->
    delete_owed(map_row(Row));
delete_owed(Tuple) when is_tuple(Tuple) ->
    try ets:select_delete(?TABLE, [{Tuple, [], [true]}]) =:= 1
    catch error:badarg -> false
    end.

%% The one way a row changes: read it, decide, swap the whole old row for the new one. A
%% swap that lost its race reads again and decides again. `gone' without a row, `keep'
%% (as a return of Decide) leaves it, `{write, New}' replaces it.
update(AgentId, Decide) ->
    Key = {owed, AgentId},
    try ets:lookup(?TABLE, Key) of
        [] ->
            gone;
        [Old] ->
            case Decide(row_map(Old)) of
                keep ->
                    skip;
                {write, New} ->
                    case cas_owed(Old, map_row(New)) of
                        true  -> {ok, New};
                        false -> update(AgentId, Decide)
                    end
            end
    catch
        error:badarg -> gone
    end.

%% @doc The owed row of AgentId, or `none'.
-spec owed(term()) -> owed_row() | none.
owed(AgentId) ->
    try ets:lookup(?TABLE, {owed, AgentId}) of
        [Row] -> row_map(Row);
        []    -> none
    catch
        error:badarg -> none
    end.

%% @doc The number of agents the gateway owes a replay: rows in state `owed' (not asked yet,
%% or waiting to be asked again) and `asked' (a replay is out), counted from the rows.
-spec owed_count() -> non_neg_integer().
owed_count() ->
    count(#{state => owed}) + count(#{state => asked}).

%% @doc The agents whose replay is out (their tail is counted): the rows in state `asked'.
-spec asked_count() -> non_neg_integer().
asked_count() ->
    count(#{state => asked}).

%% @doc The agents that have gone three rounds with no answer (`owed' or `asked').
-spec unanswered_count() -> non_neg_integer().
unanswered_count() ->
    try ets:select_count(?TABLE, [{pat(#{state => S, unanswered => '$1'}),
                                   [{'>=', '$1', ?UNANSWERED_FLAG}], [true]}
                                  || S <- [owed, asked]])
    catch error:badarg -> 0
    end.

%% @doc The agents that answered a signal with a failure: they keep no copy.
-spec no_custody_count() -> non_neg_integer().
no_custody_count() ->
    count(#{state => no_custody}).

count(Fields) ->
    try ets:select_count(?TABLE, [{pat(Fields), [], [true]}])
    catch error:badarg -> 0
    end.

%% @doc The oldest SinceMs among the rows in state `owed' or `asked', or `undefined' when
%% there is none. Reads only those rows, O(owed agents).
-spec owed_oldest_ms() -> undefined | integer().
owed_oldest_ms() ->
    try ets:select(?TABLE, [{pat(#{state => S, since_ms => '$1'}), [], ['$1']}
                            || S <- [owed, asked]]) of
        []     -> undefined;
        Sinces -> lists:min(Sinces)
    catch
        error:badarg -> undefined
    end.

%% @doc Up to Limit agents (`infinity': every one) in state `owed' whose NotBeforeMs has passed
%% at NowMs, the longest owed first. The tick reads them all and stops when the room is spent,
%% so a row that cannot be asked (no session, no room) never takes the place of one that can.
-spec owed_ready(integer(), non_neg_integer() | infinity) -> [term()].
owed_ready(NowMs, Limit) when is_integer(NowMs), (is_integer(Limit) andalso Limit >= 0)
                                                 orelse Limit =:= infinity ->
    try ets:select(?TABLE, [{pat_agent('$1', #{state => owed, since_ms => '$2',
                                              not_before_ms => '$3'}),
                             [{'=<', '$3', NowMs}], [{{'$2', '$1'}}]}]) of
        Ready -> [A || {_, A} <- first_of(lists:sort(Ready), Limit)]
    catch
        error:badarg -> []
    end.

first_of(List, infinity) -> List;
first_of(List, Limit)    -> lists:sublist(List, Limit).

%% @doc Every row in state `owed' with its agent, as owed/1 reads it (for a reader that
%% decides on a row and may have to delete exactly that row: delete_owed/1 takes it back).
-spec owed_rows() -> [{term(), owed_row()}].
owed_rows() ->
    try [{A, row_map(T)} || {A, T} <- ets:select(?TABLE, [{pat_agent('$1', #{state => owed}), [],
                                                           [{{'$1', '$_'}}]}])]
    catch error:badarg -> []
    end.

%% @doc Every row in state `no_custody' with its agent, as owed/1 reads it (for the tick's
%% absence pass: the row of an agent that has no session any more is deleted, as exactly the row
%% read, by delete_owed/1).
-spec no_custody_rows() -> [{term(), owed_row()}].
no_custody_rows() ->
    try [{A, row_map(T)} || {A, T} <- ets:select(?TABLE, [{pat_agent('$1', #{state => no_custody}), [],
                                                           [{{'$1', '$_'}}]}])]
    catch error:badarg -> []
    end.

%% @doc Every row in state `asked' with its agent, as owed/1 reads it (for the tick's
%% timeout pass, which may have to end exactly that row: ask_timeout/3 takes it back).
-spec asked_rows() -> [{term(), owed_row()}].
asked_rows() ->
    try [{A, row_map(T)} || {A, T} <- ets:select(?TABLE, [{pat_agent('$1', #{state => asked}), [],
                                                           [{{'$1', '$_'}}]}])]
    catch error:badarg -> []
    end.

%% @doc The sequence number the latest admitted entry got (0 when none, or without a
%% table). A frame admitted after a reading of it has a larger one.
-spec last_seq() -> non_neg_integer().
last_seq() ->
    case meta_atomics() of
        undefined -> 0;
        A         -> atomics:get(A, ?I_SEQ)
    end.

%% @doc An upstream call that is not the upstream process's own succeeded at NowMs (the heartbeat
%% buffer's flush, #10803): the gate and the attempt rule read it with the
%% upstream process's own last success, so a node whose only traffic is heartbeats is healthy. It
%% is one atomic write, never a message to that process and no part of any breaker. A reading
%% older than the one held is ignored. `ok' without a table: the caller is a process that may run
%% where none exists, and a health stamp must never end it.
-spec note_upstream_ok(integer()) -> ok.
note_upstream_ok(NowMs) when is_integer(NowMs) ->
    case meta_atomics() of
        undefined -> ok;
        A         -> ok = atomics:put(A, ?I_HEALTH, max(NowMs, atomics:get(A, ?I_HEALTH)))
    end.

%% @doc The monotonic ms of the last success recorded by note_upstream_ok/1, or `undefined' when
%% none was (and without a table).
-spec upstream_ok_ms() -> undefined | integer().
upstream_ok_ms() ->
    case meta_atomics() of
        undefined -> undefined;
        A         -> case atomics:get(A, ?I_HEALTH) of
                         ?NEVER -> undefined;
                         Ms     -> Ms
                     end
    end.

%% @doc Delete the `settled' rows whose last round is 30 minutes old as of NowMs and return
%% how many went (#10803). Only a `settled' row is swept: it is backoff memory and
%% nothing more. A row `owed', `asked' or `no_custody' is never swept. The reading
%% is the caller's monotonic clock and every stamp was written from the same clock in this
%% VM, so nothing here can be moved by a wall clock step.
-spec sweep_owed(integer()) -> non_neg_integer().
sweep_owed(NowMs) when is_integer(NowMs) ->
    try ets:select_delete(?TABLE, [{pat_agent('_', #{state => settled, last_round_ms => '$1'}),
                                    [{'=<', '$1', NowMs - ?SETTLED_IDLE_MS}], [true]}])
    catch
        error:badarg -> 0
    end.

%% The swap that changes a row: succeeds only if the row is still exactly Old.
cas_owed(Old, New) ->
    ets:select_replace(?TABLE, [{Old, [], [{const, New}]}]) =:= 1.

%% A row as a tuple and as a map (the key is `{owed, AgentId}', first, as the table keys
%% on element 1).
row_map(Row) ->
    [{owed, AgentId} | Fields] = tuple_to_list(Row),
    maps:from_list([{agent, AgentId} | lists:zip(?OWED_FIELDS, Fields)]).

map_row(#{agent := AgentId} = Map) ->
    list_to_tuple([{owed, AgentId} | [maps:get(F, Map) || F <- ?OWED_FIELDS]]).

%% The match head of the rows whose named fields are as given (the others match anything).
pat(Fields) ->
    pat_agent('_', Fields).

pat_agent(Agent, Fields) ->
    list_to_tuple([{owed, Agent} | [maps:get(F, Fields, '_') || F <- ?OWED_FIELDS]]).

meta_atomics() ->
    try ets:lookup(?TABLE, meta) of
        [{meta, A, _, _, _, _}] -> A;
        []                      -> undefined
    catch
        error:badarg -> undefined
    end.

%%--------------------------------------------------------------------
%% Reads
%%--------------------------------------------------------------------

%% @doc Every held entry in admission order (per-agent order preserved). Copies
%% every held frame to the caller's heap: for a recovery, never a hot path.
-spec scan() -> [entry()].
scan() ->
    Rows = ets:select(?TABLE, [{{'$1', '_', '_', '_', '_', '_', '_', '_', '_'},
                                [{is_integer, '$1'}], ['$_']}]),
    [row_entry(R) || R <- lists:keysort(1, Rows)].

%% @doc Every held entry in admission order as scan/0 reads it, WITHOUT its frame or size
%% (#10803): the restart rebuild of the upstream process indexes
%% entries by sequence number, agent, attempts, in-flight flag, session and peer and reads no
%% frame, so the table projects those fields, and the admission time (the recovery after a
%% counter repair stamps the agent's replay activity from it, COD-R3-04), and nothing else is
%% copied to the caller's heap. An entry admitted or deleted while it runs is seen or not, as
%% with scan/0.
-spec scan_index() -> [#{seq := pos_integer(), agent := term(), attempts := non_neg_integer(),
                         in_flight := boolean(), session := term(), peer := term(),
                         admitted_ms := integer()}].
scan_index() ->
    scan_index(infinity).

%% @doc scan_index/0 of the entries at or below HighWater only (see settle_marked/0), or all of
%% them for `infinity'.
-spec scan_index(non_neg_integer() | infinity) ->
          [#{seq := pos_integer(), agent := term(), attempts := non_neg_integer(),
             in_flight := boolean(), session := term(), peer := term(), admitted_ms := integer()}].
scan_index(HighWater) ->
    Guard = case HighWater of
                infinity -> [{is_integer, '$1'}];
                _        -> [{is_integer, '$1'}, {'=<', '$1', HighWater}]
            end,
    Rows = ets:select(?TABLE, [{{'$1', '$2', '_', '_', '$7', '$3', '$4', '$5', '$6'}, Guard,
                                [{{'$1', '$2', '$3', '$4', '$5', '$6', '$7'}}]}]),
    [#{seq => Seq, agent => AgentId, attempts => Attempts, in_flight => InFlight,
       session => Session, peer => Peer, admitted_ms => AdmittedMs}
     || {Seq, AgentId, Attempts, InFlight, Session, Peer, AdmittedMs} <- lists:keysort(1, Rows)].

%% @doc The oldest held entry (the lowest sequence number) without its frame:
%% `{Seq, AgentId, AdmittedMs, InFlight}', or `none' when nothing is held. For the
%% age gauge and the TTL sweep.
-spec oldest() -> none | {pos_integer(), term(), integer(), boolean()}.
oldest() ->
    try ets:first(?TABLE) of
        Seq when is_integer(Seq) ->
            case ets:lookup(?TABLE, Seq) of
                [{Seq, AgentId, _Frame, _Bytes, AdmittedMs, _Attempts, InFlight, _, _}] ->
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
    try ets:select(?TABLE, [{{'$1', '$2', '_', '_', '$3', '_', false, '_', '_'},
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

%%--------------------------------------------------------------------
%% The per-peer share (#10803)
%%--------------------------------------------------------------------

%% @doc The bucket of a peer address as the session stamps it on an entry (the text of the
%% address the gateway attributes to the connection, never a field of a frame): IPv4 as it is,
%% IPv6 cut to its /64, an IPv4-mapped IPv6 address the IPv4 host it names. `none' for anything
%% else (the placeholder for an unknown address, text that is not an address, a value that is not
%% text): such an agent is not bucketed, because a bucket for "unknown" would put every agent
%% behind one proxy into one share. A zone id parses (inet:parse_address/1 accepts fe80::1%eth0)
%% and its address is bucketed like any other, so every address of one /64, link-local ones and
%% the loopback ::1 included, shares one bucket: the whole of an IPv6 subnet is one peer.
-spec peer_key(term()) -> peer_key().
peer_key(Peer) when is_binary(Peer), byte_size(Peer) =< 255 ->
    try inet:parse_address(binary_to_list(Peer)) of
        {ok, {A, B, C, D}}                          -> {v4, {A, B, C, D}};
        {ok, {0, 0, 0, 0, 0, 16#ffff, Hi, Lo}}      -> {v4, {Hi bsr 8, Hi band 255,
                                                             Lo bsr 8, Lo band 255}};
        {ok, {A, B, C, D, _, _, _, _}}              -> {v6, {A, B, C, D}};
        {error, _}                                  -> none
    catch
        _:_ -> none
    end;
peer_key(_Other) ->
    none.

%% The closed causes of "no peer key": the placeholder a trusted proxy leaves when it gave no usable
%% claim (origin trust: no observation, never the proxy's own address) and text that is not an
%% address (or a value that is not text).
-spec peerless_causes() -> [placeholder | unparsed].
peerless_causes() -> [placeholder, unparsed].

peerless_cause(<<"unknown">>) -> placeholder;
peerless_cause(_)             -> unparsed.

%% @doc The calling process is a session whose frames are not bound by the per-address share
%% because its peer has no key (#10803): remember the process, once, under its cause. Called from
%% admission when the share is on and the peer has no bucket. A row costs one table entry and ends
%% with the process (peerless_count/0 forgets one whose process has gone).
-spec note_peerless(term()) -> ok.
note_peerless(Peer) ->
    Key = {peerless, self()},
    try ets:member(?TABLE, Key) orelse ets:insert(?TABLE, {Key, peerless_cause(Peer)}) of
        _ -> ok
    catch
        error:badarg -> ok
    end.

%% @doc The sessions that sent a Guardian report without a peer key and are still alive, by cause
%% (`#{placeholder, unparsed}'). A row whose process is gone is deleted here, so nothing can drift high
%% when a session is killed (sre-8's lesson: a count that only moves with a paired call). O(rows).
-spec peerless_count() -> #{placeholder := non_neg_integer(), unparsed := non_neg_integer()}.
peerless_count() ->
    Zero = #{placeholder => 0, unparsed => 0},
    try ets:select(?TABLE, [{{{peerless, '$1'}, '$2'}, [], [{{'$1', '$2'}}]}]) of
        Rows ->
            lists:foldl(
              fun({Pid, Cause}, Acc) ->
                      case is_process_alive(Pid) of
                          true  -> maps:update_with(Cause, fun(N) -> N + 1 end, 1, Acc);
                          false -> ets:delete_object(?TABLE, {{peerless, Pid}, Cause}), Acc
                      end
              end, Zero, Rows)
    catch
        error:badarg -> Zero
    end.

%% @doc One peer's share of the hold: `#{entries, bytes}', or `off' when the bound is off
%% (divisor 1, or no table). Entries are max(768, cap div Divisor) and bytes are the byte budget
%% div Divisor, never below two replay tails (768 entries, 1.5 MiB). Replays are marked frames
%% and are admitted under half of it, so at that floor a peer has room for one replay tail.
-spec peer_limits() -> off | #{entries := pos_integer(), bytes := pos_integer()}.
peer_limits() ->
    try {ets:lookup(?TABLE, meta), ets:lookup(?TABLE, peer_cfg)} of
        {[{meta, _, Max, MaxBytes, _, _}], [{peer_cfg, Divisor}]} -> peer_share(Max, MaxBytes, Divisor);
        _                                                        -> off
    catch
        error:badarg -> off
    end.

peer_share(_Max, _MaxBytes, 1) ->
    off;
peer_share(Max, MaxBytes, Divisor) ->
    Tails = 2,
    #{entries => max(Tails * yuzu_gw_guardian_constants:tail_entries(), Max div Divisor),
      bytes => max(Tails * yuzu_gw_guardian_constants:tail_bytes(), MaxBytes div Divisor)}.

%% @doc The entries held for a peer bucket (0 for none or an empty bucket).
-spec peer_count(peer_key()) -> non_neg_integer().
peer_count(Key) ->
    peer_counter(Key, 2).

%% @doc The frame bytes held for a peer bucket.
-spec peer_bytes(peer_key()) -> non_neg_integer().
peer_bytes(Key) ->
    peer_counter(Key, 3).

peer_counter(none, _Pos) ->
    0;
peer_counter(Key, Pos) ->
    try ets:lookup_element(?TABLE, {peer, Key}, Pos)
    catch error:badarg -> 0
    end.

%% Take the peer's share for one frame: `{ok, Key}' with the counters raised (Key is `none' when
%% the bound is off or the peer has no bucket: nothing was taken), or `refused' with every counter
%% as it was. Raised first and checked after, like the agent's, so concurrent admissions cannot
%% pass the bound together.
peer_reserve(Max, MaxBytes, Peer, Bytes, Share) ->
    case peer_divisor() of
        1 ->
            {ok, none};
        Divisor ->
            case peer_key(Peer) of
                none ->
                    note_peerless(Peer),
                    {ok, none};
                Key ->
                    #{entries := Entries, bytes := Cap} = peer_share(Max, MaxBytes, Divisor),
                    PeerKey = {peer, Key},
                    [N, B] = ets:update_counter(?TABLE, PeerKey, [{2, 1}, {3, Bytes}],
                                                {PeerKey, 0, 0}),
                    case N > Entries div Share orelse B > Cap div Share of
                        true  -> peer_unreserve(Key, Bytes), refused;
                        false -> {ok, Key}
                    end
            end
    end.

%% The key a stored entry holds a share under: its peer text's bucket, `none' when the bound is
%% off (admission took nothing).
peer_taken(Peer) ->
    case peer_divisor() of
        1 -> none;
        _ -> peer_key(Peer)
    end.

peer_divisor() ->
    try ets:lookup_element(?TABLE, peer_cfg, 2)
    catch error:badarg -> 1
    end.

%% Give back one entry and Bytes of a peer's share; the row goes when its count is 0 at that
%% instant (as agent_release/2 does).
peer_unreserve(none, _Bytes) ->
    ok;
peer_unreserve(Key, Bytes) ->
    PeerKey = {peer, Key},
    case ets:update_counter(?TABLE, PeerKey, [{2, -1}, {3, -Bytes}], {PeerKey, 1, Bytes}) of
        [0, _] -> _ = ets:select_delete(?TABLE, [{{PeerKey, 0, '_'}, [], [true]}]), ok;
        _      -> ok
    end.

%%%===================================================================
%%% Internal
%%%===================================================================

%% The counters (the node's entry count and byte total, the agent's and the peer's rows) are
%% changed in several steps, in the process that admits or deletes, so a kill between two steps
%% would leave a count for an entry that has no row, or a row with no count, for the life of the
%% node. Taking a lock around the steps would make every admit and every delete wait for every
%% other (the upstream process's deletes stopped at 6,000 admits a second), so none is taken:
%% each admit and delete writes a reservation row `{{resv, Pid}}' first and removes it last (in an
%% `after', so only a death, which runs nothing, leaves it), and looks that no repair has put up
%% the gate. An exception between two steps runs the `after', so it first leaves a reservation
%% under a marker key that is never alive (`{{resv, {failed, Ref}}}'), and raises again: the next
%% repair recounts for it as for a kill. A repair is `settle/0'.
%% @doc Make the counters exact if a process died in the middle of changing them. `clean': no
%% reservation names a dead process, nothing was touched. `repaired': one did; the counters were
%% set from the rows and the dead reservations removed. `deferred': one did, but a live
%% reservation did not end within 100 ms (or another repair is running); nothing was changed and
%% the next call tries again. Called by a restarted upstream process and on its tick; a no-op
%% without a table.
-spec settle() -> clean | repaired | deferred.
settle() ->
    case settle_marked() of
        {repaired, _HighWater} -> repaired;
        Other                  -> Other
    end.

%% @doc settle/0, and a repair also says the highest sequence number allocated at the moment the
%% repair held the gate and had drained every live admit: every entry at or below it has finished
%% its admit, follow-up included (the accepted count and the wake-up cast run inside the
%% reservation), and every entry above it is admitted after the gate went down, by a live session
%% whose own wake-up names it. A caller that indexes the rows after a repair reads
%% scan_index/1 with this mark and so never queues a live admission ahead of its own accepted count
%% (COD-R3-03).
-spec settle_marked() -> clean | deferred | {repaired, non_neg_integer()}.
settle_marked() ->
    try dead_reservations() of
        []   -> clean;
        Dead -> repair(Dead)
    catch
        error:badarg -> clean
    end.

%% The pids of the reservations whose process is dead.
dead_reservations() ->
    [P || [P] <- ets:match(?RESV, {{resv, '$1'}}), not reservation_alive(P)].

repair(_Seen) ->
    case meta_atomics() of
        undefined ->
            clean;
        A ->
            case take_gate() of
                false -> deferred;
                true  -> try repair_gated(A) after drop_gate() end
            end
    end.

%% With the gate up: wait for every live reservation to end (an operation that starts now sees
%% the gate and takes its reservation back), then nothing is changing a counter and the rows are
%% the truth. The dead reservations are removed only after the recount, and only the ones seen
%% dead: a pid that is dead stays dead.
repair_gated(A) ->
    case drain(erlang:monotonic_time(millisecond) + ?DRAIN_MS) of
        {ok, Dead} ->
            %% Read with the gate up and every live reservation drained: see settle_marked/0.
            HighWater = atomics:get(A, ?I_SEQ),
            repair_counters(A),
            lists:foreach(fun(P) -> ets:delete(?RESV, {resv, P}) end, Dead),
            {repaired, HighWater};
        timeout ->
            deferred
    end.

drain(Deadline) ->
    {Live, Dead} = lists:partition(fun reservation_alive/1,
                                   [P || [P] <- ets:match(?RESV, {{resv, '$1'}})]),
    case Live of
        [] ->
            {ok, Dead};
        _ ->
            case erlang:monotonic_time(millisecond) >= Deadline of
                true  -> timeout;
                false -> receive after 1 -> ok end, drain(Deadline)
            end
    end.

%% Put the gate up. `false' when a live process holds it (another repair); the gate of a dead
%% process is taken over (a compare-and-swap of exactly that row, so one of two takers wins).
take_gate() ->
    Me = self(),
    case ets:insert_new(?RESV, {?GATE, Me}) of
        true ->
            true;
        false ->
            case ets:lookup(?RESV, ?GATE) of
                [{?GATE, Holder} = Row] ->
                    case is_process_alive(Holder) of
                        true  -> false;
                        false -> ets:select_replace(?RESV, [{Row, [], [{const, {?GATE, Me}}]}]) =:= 1
                    end;
                [] ->
                    take_gate()
            end
    end.

drop_gate() ->
    _ = ets:delete_object(?RESV, {?GATE, self()}),
    ok.

%% Run Fun between a reservation and its removal. The reservation comes first, then the look at
%% the gate, and a repair puts the gate up first and then looks at the reservations: whichever
%% is first, one of them sees the other, so a repair never recounts under a live operation. An
%% operation that finds the gate up takes its reservation back (a repair never waits for one that
%% is only waiting), waits for the gate to go and starts again. Point is the test seam after the
%% reservation. No table: the reservation raises badarg and the caller's own table reads would.
section(Point, Fun) ->
    Key = {resv, self()},
    true = ets:insert(?RESV, {Key}),
    case ets:member(?RESV, ?GATE) of
        false ->
            try
                fault(Point),
                Fun()
            catch
                Class:Reason:Stack ->
                    %% An exception between two counter steps: the reservation is removed
                    %% below, so mark the span for repair first, then raise it again.
                    mark_for_repair(),
                    erlang:raise(Class, Reason, Stack)
            after
                release(Key)
            end;
        true ->
            release(Key),
            wait_for_gate(0),
            section(Point, Fun)
    end.

%% A reservation under a key no process can be alive for: the next settle/0 counts it as a dead
%% one and recounts, as it does after a kill. Inserted before the operation's own reservation is
%% removed, so no instant exists at which the counters are wrong and nothing says so.
mark_for_repair() ->
    try ets:insert(?RESV, {{resv, {failed, make_ref()}}})
    catch error:badarg -> true
    end.

%% A reservation key that is not a pid (see mark_for_repair/0) never names a live process.
reservation_alive(P) when is_pid(P) -> is_process_alive(P);
reservation_alive(_Marker)          -> false.

release(Key) ->
    try ets:delete(?RESV, Key)
    catch error:badarg -> true
    end.

%% Wait until the gate is gone; the gate of a dead repairer is removed by whoever finds it.
wait_for_gate(Spins) ->
    case ets:lookup(?RESV, ?GATE) of
        [] ->
            ok;
        [{?GATE, Holder} = Row] ->
            case is_process_alive(Holder) of
                true ->
                    wait(Spins),
                    wait_for_gate(Spins + 1);
                false ->
                    _ = ets:delete_object(?RESV, Row),
                    ok
            end
    end.

wait(Spins) when Spins < 100 -> erlang:yield();
wait(_Spins)                 -> receive after 1 -> ok end.

%% Set the node's count and bytes and every agent's and peer's counter from the rows. Called
%% with the gate up and no live reservation.
repair_counters(A) ->
    {Count, Bytes, Agents, Peers} = tally_rows(),
    atomics:put(A, ?I_COUNT, Count),
    atomics:put(A, ?I_BYTES, Bytes),
    reset_counters(agent, Agents),
    reset_counters(peer, Peers).

tally_rows() ->
    Match = [{{'$1', '$2', '_', '$3', '_', '_', '_', '_', '$4'}, [{is_integer, '$1'}],
              [{{'$2', '$3', '$4'}}]}],
    tally(ets:select(?TABLE, Match, 1000), 0, 0, #{}, #{}, #{}).

%% Keys is peer text => its bucket: the parse of an address is the dearest step of a row, and a
%% hold has far fewer peers than entries.
tally('$end_of_table', Count, Bytes, Agents, Peers, _Keys) ->
    {Count, Bytes, Agents, Peers};
tally({Rows, Continuation}, Count, Bytes, Agents, Peers, Keys) ->
    {Count1, Bytes1, Agents1, Peers1, Keys1} =
        lists:foldl(fun({AgentId, B, Peer}, {N, Sum, Ag, Pe, Ks}) ->
                            {Key, Ks1} = case Ks of
                                             #{Peer := Known} -> {Known, Ks};
                                             _ -> K = peer_taken(Peer), {K, Ks#{Peer => K}}
                                         end,
                            {N + 1, Sum + B, add_share(AgentId, B, Ag),
                             case Key of
                                 none -> Pe;
                                 _    -> add_share(Key, B, Pe)
                             end, Ks1}
                    end, {Count, Bytes, Agents, Peers, Keys}, Rows),
    tally(ets:select(Continuation), Count1, Bytes1, Agents1, Peers1, Keys1).

add_share(Key, Bytes, Map) ->
    maps:update_with(Key, fun({N, B}) -> {N + 1, B + Bytes} end, {1, Bytes}, Map).

%% Every counter row of Kind (`agent' or `peer') becomes what the rows say; one with no row
%% behind it goes.
reset_counters(Kind, Shares) ->
    maps:foreach(fun(Key, {N, B}) -> true = ets:insert(?TABLE, {{Kind, Key}, N, B}) end, Shares),
    Stale = [Key || Key <- ets:select(?TABLE, [{{{Kind, '$1'}, '_', '_'}, [], ['$1']}]),
                    not maps:is_key(Key, Shares)],
    lists:foreach(fun(Key) -> true = ets:delete(?TABLE, {Kind, Key}) end, Stale).

-ifdef(TEST).
%% A test seam: the process whose dictionary names Point in `die_at' dies there, untrappably, as
%% a kill would (no `after' runs); one that names it in `raise_at' raises an error there; one that names it in `{pause_at, Tester}' tells Tester and
%% waits there for `resume'. Production builds compile it to nothing.
fault(Point) ->
    case erlang:get({?MODULE, die_at}) of
        Point -> exit(self(), kill), receive never -> ok end;
        _     -> ok
    end,
    case erlang:get({?MODULE, raise_at}) of
        Point -> erlang:error({injected, Point});
        _     -> ok
    end,
    case erlang:get({?MODULE, pause_at}) of
        {Point, Tester} -> Tester ! {paused, self(), Point}, receive resume -> ok end;
        _               -> ok
    end.
-else.
fault(_Point) ->
    ok.
-endif.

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

row_entry({Seq, AgentId, Frame, Bytes, AdmittedMs, Attempts, InFlight, Session, Peer}) ->
    #{seq => Seq, agent => AgentId, frame => Frame, bytes => Bytes,
      admitted_ms => AdmittedMs, attempts => Attempts, in_flight => InFlight,
      session => Session, peer => Peer}.

%% Give back one entry and Bytes of the agent's share; remove the row only if its
%% count is 0 at that instant (select_delete is atomic per object, so a concurrent
%% admission that has already raised it keeps the row).
agent_release(AgentId, Bytes) ->
    AgentKey = {agent, AgentId},
    case ets:update_counter(?TABLE, AgentKey, [{2, -1}, {3, -Bytes}], {AgentKey, 1, Bytes}) of
        [0, _] -> _ = ets:select_delete(?TABLE, [{{AgentKey, 0, '_'}, [], [true]}]), ok;
        _ -> ok
    end.
