%%%-------------------------------------------------------------------
%%% @doc The two commands the gateway sends its own agents about the Guardian reports
%%% it gave up on (plan v2 3.3, 3.11): `hold' and `replay'.
%%%
%%% `hold' says "the gateway could not pass your reports on and returned them: keep your
%%% own copy". `replay' says "the server is reachable again: send your copy". They are
%%% sent through the agent's session process (yuzu_gw_agent:guardian_signal/3), which
%%% writes them to the agent's stream like any command.
%%%
%%% SECURITY (plan 3.11). These are the ONLY two commands the gateway originates. Both
%%% are built here from the closed atom, with no parameter, no payload and no argument
%%% that any request, upstream answer or agent can influence: `command/1' has two
%%% clauses and no other, so a third command is a new function clause that a reviewer
%%% sees, not a value that arrives. They go only to an agent the gateway itself holds a
%%% live session for (the registry's local table), by the agent id the gateway
%%% asserted at registration. The command id is non-empty and gateway-minted, and that
%%% is load-bearing: a reply to a command with an empty id is read as a Guardian event
%%% and forwarded to the server (yuzu_gw_guardian:is_guardian_frame/1), so an old agent
%%% that answers "unknown __guard__ action" would send that answer upstream as an
%%% event. With the id it is dropped in the session (`is_signal_reply/1') and counted.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_guardian_signal).

-export([command/1, is_signal_reply/1, signals/0]).

-export_type([signal/0]).

-type signal() :: hold | replay.

%% The prefix of every command id the gateway mints for a signal. A real command id is
%% never taken for one: the session looks its pending commands up first.
-define(ID_PREFIX, <<"gwg-">>).

%% @doc The two signals, in the order the telemetry labels list them.
-spec signals() -> [signal()].
signals() -> [hold, replay].

%% @doc The CommandRequest for Signal: the reserved `__guard__' plugin, the action
%% named for the signal and a fresh non-empty command id; nothing else.
-spec command(signal()) -> #{command_id := binary(), plugin := binary(), action := binary()}.
command(hold) ->
    #{command_id => new_id(), plugin => <<"__guard__">>, action => <<"hold">>};
command(replay) ->
    #{command_id => new_id(), plugin => <<"__guard__">>, action => <<"replay">>}.

%% @doc Whether a command id is one the gateway minted for a signal: a reply carrying it
%% is the agent's answer to a signal (an old agent's "unknown action") and is dropped.
-spec is_signal_reply(term()) -> boolean().
is_signal_reply(<<"gwg-", _/binary>>) -> true;
is_signal_reply(_)                    -> false.

new_id() ->
    <<?ID_PREFIX/binary, (string:lowercase(binary:encode_hex(crypto:strong_rand_bytes(8))))/binary>>.
