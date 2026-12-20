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
         id_prefix/0, reply_words/0, signal_actions/0, no_copy_failure_prefixes/0]).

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
