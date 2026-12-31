%%%-------------------------------------------------------------------
%%% @doc The custody constants the gateway and the agent mirror (#10803): the
%%% ONE place on the gateway side that names each of them. A module that needs one reads it from
%%% here and carries no literal of its own.
%%%
%%% The agent keeps a copy of its recent Guardian reports and sends it again when the gateway
%%% asks (the `replay' signal); the two sides must agree on how much that copy is, how long a
%%% held report lives, and the words they say to each other. They are two code bases (Erlang and
%%% C++), so the agreement is a test on each side that writes the same numbers out as literals
%%% (`yuzu_gw_guardian_constants_tests' here; `test_guardian_resend_tail.cpp' for the agent): a change to one
%%% side fails its own test and tells whoever makes it to change the other.
%%%
%%% | name                        | value   | the agent's twin / the rule                      |
%%% | report_cap_bytes            | 128 KiB | the largest report payload the gateway accepts  |
%%% | frame_allowance_bytes       | 4 KiB   | the wrapper around a payload (measured 168 B, 172 with ack1)   |
%%% | tail_entries / tail_bytes   | 384 / 768 KiB | the agent's replay tail (its whole copy)                  |
%%% | min_per_agent_entries       | 384     | the tail: a cap below it cannot admit a replay  |
%%% | hold_ttl_ms                 | 10 min  | the hold's default life; the agent's resend age (15 min) is longer, so a report is not resent while the hold still has it |
%%% | agent_trim_age_ms           | 15 min  | the age at which the agent resends a report nobody has acknowledged; at least 5 min over the hold's TTL (the gateway reads it only in a pin). The agent drops a copy at 7 days old, not at this age |
%%% | replay_floor_ms             | 30 s    | the agent answers `busy' to a replay this soon after the last one it honoured; the gateway then waits this long |
%%% | backoff_base_ms/max_ms      | 30 s / 10 min | the owed row's backoff, 30 s * 2^Rounds   |
%%% | id_prefix                   | `gwg-'  | every signal's command id; the session reads a reply by it |
%%% | reply_words                 | held, done, busy | the agent's three answers              |
%%% | signal_actions              | hold, replay | the two parameterless commands; `ack' is the third (ack_action) |
%%% | no_copy_failure_prefixes    | two texts | the ONLY FAILURE outputs that say "I keep no copy" (see below) |
%%% | ack_action                  | ack     | the third command: these reports are settled      |
%%% | ack_marker                  | `ack1'  | the `output' of a Guardian frame whose agent wants an ack |
%%% | ack_ref_bytes               | 16      | a report's ref: the first bytes of SHA-256 of its payload |
%%% | ack_max_refs                | 256     | the most refs in one `ack' command (4 KiB)        |
%%% | ack_pending_max             | 16384   | the most refs waiting for a flush on a node (gateway only) |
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
         ack_action/0, ack_marker/0, ack_ref_bytes/0, ack_max_refs/0, ack_pending_max/0]).

%% @doc The largest payload of one report (128 KiB). Above it a report is refused as too_large.
-spec report_cap_bytes() -> pos_integer().
report_cap_bytes() -> 131072.

%% @doc How far over the payload cap the whole encoded frame may be (4 KiB).
-spec frame_allowance_bytes() -> pos_integer().
frame_allowance_bytes() -> 4096.

%% @doc The entries of one replay tail (the agent's copy), and what a full one counts in bytes.
-spec tail_entries() -> pos_integer().
tail_entries() -> 384.

-spec tail_bytes() -> pos_integer().
tail_bytes() -> 786432.

%% @doc The hold's default time to live in ms.
-spec hold_ttl_ms() -> pos_integer().
hold_ttl_ms() -> 600000.

%% @doc The age at which the agent resends a report of its copy that nobody has acknowledged
%% (15 minutes, in ms). The copy is not discarded at this age: it is released by an `ack', by the
%% copy's size and resend bounds, or at 7 days old. It must stay at least five minutes over hold_ttl_ms/0, so the agent does not
%% resend a report the gateway still holds (pinned in yuzu_gw_guardian_constants_tests). Agents older
%% than #11101 have no such copy, and the gateway reads this one nowhere but in that pin.
-spec agent_trim_age_ms() -> pos_integer().
agent_trim_age_ms() -> 900000.

%% @doc The least time between two replays the agent honours: it answers `busy' and sends nothing
%% to a replay that comes sooner than this after the last one it sent (30 seconds). The gateway
%% waits this long before it asks again after a `busy'.
-spec replay_floor_ms() -> pos_integer().
replay_floor_ms() -> 30000.

%% @doc The lowest valid guardian_hold_max_per_agent: a cap below one tail can never admit a
%% whole replay round (#10803).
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

%% @doc The action of the acknowledgement command of the `__guard__' plugin.
-spec ack_action() -> binary().
ack_action() -> <<"ack">>.

%% @doc The `output' an agent sets on a Guardian frame it keeps a copy of and wants
%% acknowledged. Any other value, or none, is never acknowledged.
-spec ack_marker() -> binary().
ack_marker() -> <<"ack1">>.

%% @doc The bytes of one report's ref: the first 16 of the SHA-256 of its payload.
-spec ack_ref_bytes() -> 16.
ack_ref_bytes() -> 16.

%% @doc The most refs one `ack' command carries (so its payload is at most 4 KiB).
-spec ack_max_refs() -> 256.
ack_max_refs() -> 256.

%% @doc The most refs waiting for a flush on this node; past it a new ref is dropped and
%% counted (the agent keeps its copy; no report is lost, the server has settled it).
-spec ack_pending_max() -> pos_integer().
ack_pending_max() -> 16384.
