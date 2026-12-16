%%%-------------------------------------------------------------------
%%% @doc Gateway-side interception of the Guardian "__guard__" side-channel.
%%%
%%% Guardian drift events travel agent -> server as UNSOLICITED
%%% CommandResponses (plugin="__guard__", action="event", payload = a
%%% serialized GuaranteedStateEvent) — they carry no command_id and are not a
%%% reply to any dispatched command. In gateway mode the agent's Subscribe
%%% stream terminates at the gateway, so such a frame would fall through to the
%%% "Orphaned response" drop in yuzu_gw_agent:streaming/3. This module is the
%%% single decision point that recognises those frames and forwards them
%%% upstream via GatewayUpstream.ForwardGuardianMessage instead.
%%%
%%% Kept deliberately thin and separate from yuzu_gw_agent (small-module
%%% preference): classification + delegation only. The frame is admitted, in the
%%% calling process, to the hold table (yuzu_gw_guardian_store, owned by the
%%% supervisor) by yuzu_gw_upstream:forward_guardian_message/2, which then wakes
%%% the upstream process with the sequence number of the entry. The bounded,
%%% circuit-aware RPC send, its retries and the counters of every outcome live in
%%% yuzu_gw_upstream where the breaker and channel already live, so this module
%%% adds no new failure-handling surface.
%%%
%%% SECURITY: AgentId is the gateway-asserted identity passed in by the caller
%%% (the agent's bound gen_statem state), NEVER read from the frame — a
%%% compromised/buggy agent therefore cannot attribute a drift event to another
%%% agent. See docs/yuzu-guardian-design-v1.1.md §24.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_guardian).

-export([intercept/2, is_guardian_frame/1]).

%% Reserved plugin name for the Guardian side-channel (mirrors the C++
%% server's "__guard__" intercept in agent_service_impl.cpp and the agent's
%% reserved-name handling in agent.cpp).
-define(GUARD_PLUGIN, <<"__guard__">>).

%% @doc If ResponseFrame is a Guardian side-channel message, hold it for the
%% upstream and return `forwarded`; otherwise return `passthrough` so the
%% caller runs its normal command-correlation handling. `forwarded` means the
%% frame was taken over, not that it is stored: it is held until delivered or
%% counted lost (a full hold counts it lost at once, with a reason). It never
%% blocks the caller's gen_statem: the admission is an ETS write and the wake-up
%% of the upstream process is a cast that carries no frame.
-spec intercept(binary(), map()) -> forwarded | passthrough.
intercept(AgentId, ResponseFrame) ->
    case is_guardian_frame(ResponseFrame) of
        true ->
            yuzu_gw_upstream:forward_guardian_message(AgentId, ResponseFrame),
            forwarded;
        false ->
            passthrough
    end.

%% @doc A frame is a Guardian side-channel message iff its `plugin` field is the
%% reserved "__guard__" name AND it carries no `command_id` — i.e. it is an
%% UNSOLICITED drift event, not a reply. A "__guard__" frame that DOES carry a
%% command_id is a SOLICITED reply (get_status / push_rules) and must take the
%% normal command-correlation path so its `pending` entry completes and the
%% caller is answered — intercepting it here would strand the pending entry and
%% drop the reply (H2 / #1209). Reads the binary key first then the atom key,
%% mirroring how yuzu_gw_agent reads command_id/plugin (gpb maps decode yields
%% atom keys; the binary-key fallback keeps it robust to either shape).
-spec is_guardian_frame(term()) -> boolean().
is_guardian_frame(Frame) when is_map(Frame) ->
    Plugin = maps:get(<<"plugin">>, Frame, maps:get(plugin, Frame, undefined)),
    CmdId = maps:get(<<"command_id">>, Frame, maps:get(command_id, Frame, undefined)),
    ?GUARD_PLUGIN =:= Plugin andalso is_empty_command_id(CmdId);
is_guardian_frame(_) ->
    false.

%% A solicited reply always carries a non-empty command_id; an unsolicited event
%% leaves it unset, which gpb decodes as <<>> (or the key is absent → undefined).
-spec is_empty_command_id(term()) -> boolean().
is_empty_command_id(undefined) -> true;
is_empty_command_id(<<>>) -> true;
is_empty_command_id("") -> true;
is_empty_command_id(_) -> false.
