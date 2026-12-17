%%%-------------------------------------------------------------------
%%% @doc The custody constants the gateway and the agent mirror (plan v3 section 8, row 6): the
%%% ONE place on the gateway side that names each of them. A module that needs one reads it from
%%% here and carries no literal of its own.
%%%
%%% The agent keeps a copy of its recent Guardian reports and sends it again when the gateway
%%% asks (the `replay' signal); the two sides must agree on how much that copy is, how long a
%%% held report lives, and the words they say to each other. They are two code bases (Erlang and
%%% C++), so the agreement is a test on each side that writes the same numbers out as literals
%%% (`yuzu_gw_guardian_constants_tests' here; the agent's twin lands with PR 4): a change to one
%%% side fails its own test and tells whoever makes it to change the other.
%%%
%%% | name                        | value   | the agent's twin / the rule                      |
%%% | report_cap_bytes            | 128 KiB | the largest report payload the gateway accepts  |
%%% | frame_allowance_bytes       | 4 KiB   | the wrapper around a payload (measured 168 B)   |
%%% | tail_entries / tail_bytes   | 384 / 768 KiB | the agent's replay tail (256 rule reports and 128 DEX observations) |
%%% | min_per_agent_entries       | 384     | the tail: a cap below it cannot admit a replay  |
%%% | hold_ttl_ms                 | 10 min  | the hold's default life; the agent's trim age (15 min) is longer, so a report is never trimmed before the hold gave it up |
%%% | agent_trim_age_ms           | 15 min  | the age the agent's copy of a report is specified to be kept to; at least 5 min over the hold's TTL (the gateway reads it only in a pin) |
%%% | replay_floor_ms             | 30 s    | the agent answers `busy' to a replay this soon after the last one it honoured; the gateway then waits this long |
%%% | backoff_base_ms/max_ms      | 30 s / 10 min | the owed row's backoff, 30 s * 2^Rounds   |
%%% | id_prefix                   | `gwg-'  | every signal's command id; the session reads a reply by it |
%%% | reply_words                 | held, done, busy | the agent's three answers              |
%%% | signal_actions              | hold, replay | the two fixed commands the gateway sends   |
%%% | no_copy_failure_prefixes    | two texts | the ONLY FAILURE outputs that say "I keep no copy" (see below) |
%%% | invalid_burst_agents         | 3       | agents whose latest answer is INVALID_ARGUMENT: a server fault, at least |
%%% | invalid_burst_ms             | 60000   | the window the latest answers are taken over          |
%%% | invalid_burst_fraction       | {1, 4}  | and at least a quarter of the agents answered in it   |
%%% | invalid_returns_per_report   | 3       | returns of ONE report while the brake is ON           |
%%% | invalid_returns_per_agent    | 1152    | returns of ALL one agent's reports while ON (3 x tail_entries) |
%%% | invalid_return_memory_ms     | 3600000 | how long a report's return count is kept              |
%%% | invalid_tracked_max          | 250000  | agents the brake holds an answer of (and agent counts) |
%%% | invalid_returns_tracked_factor | 4     | report counts held = this x invalid_tracked_max (1000000); past it the agent cap alone bounds |
%%%
%%% A FAILURE reply to a signal proves the agent keeps no copy only when its output starts with
%%% one of `no_copy_failure_prefixes': the texts the agent writes when it does not know the
%%% `hold' / `replay' action ("unknown __guard__ action: <action>", agents/core/src/
%%% guardian_engine.cpp) or has no guardian engine ("guardian engine not initialised",
%%% agents/core/src/agent.cpp). Any other FAILURE (the agent writes "guardian dispatch threw
%%% (firewalled)" for a passing fault) changes nothing on the gateway. The agent's twin of the
%%% rule: an agent never answers FAILURE to a signal for a passing fault (it answers `busy').
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_guardian_constants).

-export([report_cap_bytes/0, frame_allowance_bytes/0, tail_entries/0, tail_bytes/0,
         hold_ttl_ms/0, agent_trim_age_ms/0, replay_floor_ms/0, min_per_agent_entries/0,
         backoff_base_ms/0, backoff_max_ms/0,
         id_prefix/0, reply_words/0, signal_actions/0, no_copy_failure_prefixes/0,
         invalid_burst_agents/0, invalid_burst_ms/0, invalid_burst_fraction/0,
         invalid_returns_per_report/0, invalid_returns_per_agent/0, invalid_return_memory_ms/0, invalid_tracked_max/0,
         invalid_returns_tracked_factor/0]).

%% @doc The largest payload of one report (128 KiB). Above it a report is refused as too_large.
-spec report_cap_bytes() -> pos_integer().
report_cap_bytes() -> 131072.

%% @doc How far over the payload cap the whole encoded frame may be (4 KiB).
-spec frame_allowance_bytes() -> pos_integer().
frame_allowance_bytes() -> 4096.

%% @doc The entries of one replay tail (the agent's copy), and what a full one reserves in bytes.
-spec tail_entries() -> pos_integer().
tail_entries() -> 384.

-spec tail_bytes() -> pos_integer().
tail_bytes() -> 786432.

%% @doc The hold's default time to live in ms.
-spec hold_ttl_ms() -> pos_integer().
hold_ttl_ms() -> 600000.

%% @doc The age the agent's copy of a report is specified to be kept to (15 minutes, in ms): the
%% agent does not trim a report from its copy sooner. It must stay at least five minutes over
%% hold_ttl_ms/0, so a report the gateway gives up on is still in the agent's copy when the agent
%% is asked for it (pinned in yuzu_gw_guardian_constants_tests). No released agent has this copy;
%% the agent's own constant is the PR 4 twin of this one, and the gateway reads this one nowhere
%% but in that pin.
-spec agent_trim_age_ms() -> pos_integer().
agent_trim_age_ms() -> 900000.

%% @doc The least time between two replays the agent honours: it answers `busy' and sends nothing
%% to a replay that comes sooner than this after the last one it sent (30 seconds). The gateway
%% waits this long before it asks again after a `busy'.
-spec replay_floor_ms() -> pos_integer().
replay_floor_ms() -> 30000.

%% @doc The lowest valid guardian_hold_max_per_agent: a cap below one tail can never admit a
%% whole replay round (plan v3 hp-5).
-spec min_per_agent_entries() -> pos_integer().
min_per_agent_entries() -> tail_entries().

%% @doc The backoff of an owed row after Rounds failed rounds is base * 2^Rounds, at most max.
-spec backoff_base_ms() -> pos_integer().
backoff_base_ms() -> 30000.

-spec backoff_max_ms() -> pos_integer().
backoff_max_ms() -> 600000.

%% @doc The prefix of every command id the gateway mints for a signal.
-spec id_prefix() -> binary().
id_prefix() -> <<"gwg-">>.

%% @doc The words of the agent's three answers to a signal: `held', `done', `busy'.
-spec reply_words() -> {binary(), binary(), binary()}.
reply_words() -> {<<"held">>, <<"done">>, <<"busy">>}.

%% @doc The actions of the two signals, as the `__guard__' plugin knows them: `hold', `replay'.
-spec signal_actions() -> {binary(), binary()}.
signal_actions() -> {<<"hold">>, <<"replay">>}.

%% @doc The two outputs of a FAILURE reply that say the agent keeps no copy of its reports: an
%% agent that does not know the action, and one with no guardian engine. A reply's output
%% matches when it STARTS with one of them (the first is followed by ": " and the action).
-spec no_copy_failure_prefixes() -> [binary()].
no_copy_failure_prefixes() ->
    [<<"unknown __guard__ action">>, <<"guardian engine not initialised">>].

%% @doc The brake on INVALID_ARGUMENT (the owner's ruling of 2026-12-17; the rule is
%% yuzu_gw_guardian_brake). INVALID_ARGUMENT is the server saying one report can never be stored,
%% and that report is lost{rejected}. The brake is ON while, over the agents that answered within
%% the window, at least this many have INVALID_ARGUMENT as their LATEST answer AND they are at least
%% invalid_burst_fraction/0 of all that answered: then the server is wrong, not they. Three is the
%% least that rules out two agents running one bad build. The fraction keeps a few identities with
%% bad reports among many that deliver (hostile ones, say) from turning it ON: 3 of 20 is 13 %,
%% a server bug that rejects most agents is far over a quarter. The price: the reports answered
%% before it is ON (and every one of a few bad agents) are lost, as each was refused on its own.
-spec invalid_burst_agents() -> pos_integer().
invalid_burst_agents() -> 3.

%% @doc The window of invalid_burst_agents/0 (monotonic ms): a minute is twice the replay gate's
%% own 30 s probe cadence. An answer older than the window is not counted; the brake keeps it in
%% two generations of half a window, so one lives for between half a window and a window.
-spec invalid_burst_ms() -> pos_integer().
invalid_burst_ms() -> 60000.

%% @doc The least share of the agents answered in the window whose latest answer must be
%% INVALID_ARGUMENT for the brake to be ON, as {Numerator, Denominator}: a quarter.
-spec invalid_burst_fraction() -> {pos_integer(), pos_integer()}.
invalid_burst_fraction() -> {1, 4}.

%% @doc While the brake is ON, one REPORT (an agent and a fingerprint of its frame, which the
%% agent's replay sends again unchanged) comes back as server_rejecting at most this many times; the
%% next is lost{rejected}, so a report the server keeps rejecting cannot loop for ever. The count is
%% kept apart from the answer window: no answer resets it, only that report being delivered, or
%% invalid_return_memory_ms without it.
-spec invalid_returns_per_report() -> pos_integer().
invalid_returns_per_report() -> 3.

%% @doc While the brake is ON, ONE AGENT's reports come back as server_rejecting at most this many
%% times in an hour (invalid_return_memory_ms), whatever their frames; past it the report is
%% lost{rejected}. The per-report cap alone is keyed on a hash of the frame, which is the agent's own
%% bytes: an agent that varies them on every replay gets a fresh key each time and loops without
%% bound. The value is what an honest agent can need: the replay tail it reserves is
%% tail_entries/0 (384) reports, and each may come back invalid_returns_per_report/0 (3) times, so
%% 3 x 384 = 1152; an agent that is returned more than its whole tail three times over in an hour is
%% not replaying its tail. Only time ages the count out: no delivery, of any report, resets it.
-spec invalid_returns_per_agent() -> pos_integer().
invalid_returns_per_agent() -> 3 * tail_entries().

%% @doc How long a report's return count is kept (monotonic ms): an hour, so a loop that comes round
%% every few minutes is counted and a report the server rejected long ago starts afresh.
-spec invalid_return_memory_ms() -> pos_integer().
invalid_return_memory_ms() -> 3600000.

%% @doc How many agents the brake holds an answer of at most, and how many agents it counts
%% returns of: 250000, the default of the hold's own entry cap, so a real fleet (at most one agent
%% per held entry) does not reach it; the upstream process raises it to the hold's configured cap
%% when that is larger (up to 1000000). Measured at about 120 bytes per entry, key binary included
%% (a 48-byte agent id), so about 30 MB when full at the default and 120 MB at the most. When it is
%% full a new answer evicts only an entry of its own kind (rejected or delivered), or is not recorded.
%% The per-REPORT counts are sized separately, by invalid_returns_tracked_factor/0, because their
%% keys are reports, not agents.
-spec invalid_tracked_max() -> pos_integer().
invalid_tracked_max() -> 250000.

%% @doc The per-report return counts are held for at most this many times the brake's agent bound
%% (1000000 reports at the default). The keys are reports, and one honest agent can have a tail of
%% tail_entries/0 (384) of them, so a fleet-wide fault of 20000 agents can return 7.7 million
%% reports in an hour: a bound sized in agents would be full within minutes (the first form was, at
%% 250000, and lost every later report, the very loss the brake exists to prevent). Neither bound is
%% the loss bound: when the map is full a report of an agent still below its own cap
%% (invalid_returns_per_agent/0, 1152 an hour, held per agent) is returned all the same and only
%% loses its own per-report count, so the loop is still bounded by the agent cap and the memory by
%% this constant. 20000 agents with full tails would need 7.7 million entries, 31 times the agent
%% bound and about 1.1 GB, which is not held: that is what the fallback is for. Measured at about 150
%% bytes per entry (1000000 entries of a 46-byte agent id and an integer fingerprint, each with its own
%% id), so about 150 MB when full at the default; the cap scales with the bound the upstream process
%% passes (the hold's own entry cap when that is larger), so 4000000 entries, about 600 MB, at the most
%% (a hold cap of 1000000), which only a fault that returns reports of a million agents in an hour
%% reaches. The map is empty until the brake is ON.
-spec invalid_returns_tracked_factor() -> pos_integer().
invalid_returns_tracked_factor() -> 4.
