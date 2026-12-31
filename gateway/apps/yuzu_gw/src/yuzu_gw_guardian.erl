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

-export([intercept/2, intercept/3, is_guardian_frame/1]).
-export([give_up/2, give_up/3, give_up/4]).
-export([disposition/1, reasons/0, returned_reasons/0, lost_reasons/0,
         after_acceptance_reasons/0, owed_reasons/0]).

-export_type([reason/0, counter/0, disposition/0]).

%% Every reason the gateway gives up on a Guardian forward, and what each one means
%% (#10803, "the give-up table"). `returned' says the report is handed back to the agent,
%% which can send it again only if it keeps its own copy (the agent half of this work); `lost' says the
%% report is gone. `owed' says the agent is marked as owed a replay. `after_acceptance'
%% separates the two ends a forward can have: refused at admission (never counted
%% accepted) or retired after it was accepted. This is the ONE place the three facts
%% live: the counters' label sets, their pre-seeding, the telemetry event a give-up
%% emits, the owed marking and the balance the tests and the docs state are all read
%% from it, so a new reason is one row here and nothing else decides.
%%
%% `too_large' and `unavailable' never mark owed: a replay cannot make a report
%% smaller or create a table. `rejected' (the server says the request is wrong) is lost:
%% sending the same bytes again cannot work. `poison' (the fleet shows the report itself is
%% the problem) is only the gateway's inference, so it is returned and owed like `attempts':
%% the gateway never ends a report on its own judgment (#10803, the owner's ruling), and
%% the label is kept for diagnosis. Only a server refusal or a provable fault is lost.
%%
%% `no_custody' and `no_custody_refused' (#10803, decision 3) are never a caller's reason: they
%% are what an owing reason becomes when the agent has PROVED it keeps no copy (it answered a
%% gateway signal with a failure, so its row is `no_custody'): the report is then gone, not
%% returned. The first is the after-acceptance end (an entry the hold had accepted), the second the
%% refusal at admission; give_up/4 picks one by the original reason's own after-acceptance flag, so
%% the balance accepted = delivered + held + returned + lost keeps its terms. They owe nothing:
%% there is no copy to ask for.
-type reason() :: ttl | attempts | crashed | queue_full | bytes_full | agent_full |
                  peer_full | poison | rejected | too_large | unavailable |
                  no_custody | no_custody_refused.
-type counter() :: returned | lost.
-type disposition() :: #{counter := counter(), owed := boolean(), after_acceptance := boolean()}.

-define(GIVE_UPS, [
    %% {Reason, Counter, Owed, AfterAcceptance}
    {ttl,         returned, true,  true},
    {attempts,    returned, true,  true},
    {crashed,     returned, true,  true},
    {queue_full,  returned, true,  false},
    {bytes_full,  returned, true,  false},
    {agent_full,  returned, true,  false},
    {peer_full,   returned, true,  false},
    {poison,      returned, true,  true},
    {rejected,    lost,     false, true},
    {too_large,   lost,     false, false},
    {unavailable, lost,     false, false},
    {no_custody,  lost,     false, true},
    {no_custody_refused, lost, false, false}
]).

%% Reserved plugin name for the Guardian side-channel (mirrors the C++
%% server's "__guard__" intercept in agent_service_impl.cpp and the agent's
%% reserved-name handling in agent.cpp).
-define(GUARD_PLUGIN, <<"__guard__">>).
%% How many times the rebind of an older session's row (owe_other_session/5) reads again after
%% its compare-and-swap found the row changed, before it leaves the row.
-define(OWE_TRIES, 3).

%% @doc If ResponseFrame is a Guardian side-channel message, hold it for the
%% upstream and return `forwarded`; otherwise return `passthrough` so the
%% caller runs its normal command-correlation handling. `forwarded` means the
%% frame was taken over, not that it is stored: it is held until delivered or
%% given up (a full hold gives it up at once, with a reason, see give_up/2). It never
%% blocks the caller's gen_statem: the admission is an ETS write and the wake-up
%% of the upstream process is a cast that carries no frame.
-spec intercept(binary(), map()) -> forwarded | passthrough.
intercept(AgentId, ResponseFrame) ->
    intercept(AgentId, ResponseFrame, #{}).

%% @doc intercept/2 for a session that knows its own session id and peer address (Origin,
%% `#{session => Id, peer => Addr}'): they are stamped on the held entry, so a later
%% give-up of it says which session it belonged to (#10803).
-spec intercept(binary(), map(), yuzu_gw_guardian_store:origin()) -> forwarded | passthrough.
intercept(AgentId, ResponseFrame, Origin) ->
    case is_guardian_frame(ResponseFrame) of
        true ->
            yuzu_gw_upstream:forward_guardian_message(AgentId, ResponseFrame, Origin),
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

%%--------------------------------------------------------------------
%% The give-up table
%%--------------------------------------------------------------------

%% @doc What giving up on a forward for Reason means: which counter it is counted in,
%% whether it marks the agent owed, and whether the forward had been accepted.
-spec disposition(reason()) -> disposition().
disposition(Reason) ->
    {Reason, Counter, Owed, After} = lists:keyfind(Reason, 1, ?GIVE_UPS),
    #{counter => Counter, owed => Owed, after_acceptance => After}.

%% @doc Every reason, in table order.
-spec reasons() -> [reason()].
reasons() -> [R || {R, _, _, _} <- ?GIVE_UPS].

%% @doc The reasons of the `returned' counter: the report is handed back to the agent.
-spec returned_reasons() -> [reason()].
returned_reasons() -> [R || {R, returned, _, _} <- ?GIVE_UPS].

%% @doc The reasons of the `lost' counter: the report is gone.
-spec lost_reasons() -> [reason()].
lost_reasons() -> [R || {R, lost, _, _} <- ?GIVE_UPS].

%% @doc The reasons that end a forward the hold had accepted (the others are refused
%% at admission and were never counted accepted). The balance is
%% accepted = delivered + held + the sum of these reasons across both counters.
-spec after_acceptance_reasons() -> [reason()].
after_acceptance_reasons() -> [R || {R, _, _, true} <- ?GIVE_UPS].

%% @doc The reasons that mark the agent owed.
-spec owed_reasons() -> [reason()].
owed_reasons() -> [R || {R, _, true, _} <- ?GIVE_UPS].

%% @doc Count a give-up: one forward of AgentId that the gateway ended for Reason,
%% on the counter the table assigns it (`forward_returned' or `forward_lost', whose
%% `reason' label is Reason), and, when the table says the reason marks the agent owed,
%% mark it (see below). Every end of a forward except delivery goes through here, so no
%% site chooses a counter or decides an owed row.
%%
%% The marking does not ask the registry whether the agent has a session (#10803,
%% UP-15): between an owner's death and its successor's registration the registry has
%% none although the stream is alive and the agent will not resend, and a mark skipped then
%% is a report nobody ever sends again. A row for an agent that has no session, and never
%% will, costs one small row, which the signal tick deletes after 120 s of absence. The row
%% takes the session and peer of Origin (the held entry's, or the session's own at an
%% admission refusal), so that a signal and a later session end can tell whose row it is.
-spec give_up(binary(), reason()) -> ok.
give_up(AgentId, Reason) ->
    give_up(AgentId, Reason, 1).

%% @doc give_up/2 for Count forwards of one agent that ended for the same reason.
-spec give_up(binary(), reason(), pos_integer()) -> ok.
give_up(AgentId, Reason, Count) ->
    give_up(AgentId, Reason, Count, #{}).

%% @doc give_up/3 for forwards that came from Origin (see yuzu_gw_guardian_store:origin()).
-spec give_up(binary(), reason(), pos_integer(), yuzu_gw_guardian_store:origin()) -> ok.
give_up(AgentId, Reason, Count, Origin) when is_integer(Count), Count > 0, is_map(Origin) ->
    #{counter := Counter, owed := Owed, after_acceptance := After} = disposition(Reason),
    %% The mark comes first: whether the agent keeps a copy decides WHICH counter the give-up is
    %% on, and exactly one counter moves per give-up (the balance is over their sum).
    {Counted, CountedReason} =
        case Owed andalso owe(AgentId, Origin) of
            no_custody -> {lost, custody_reason(After)};
            _          -> {Counter, Reason}
        end,
    telemetry:execute([yuzu, gw, guardian, event_name(Counted)], #{count => Count},
                      #{reason => CountedReason}),
    ok.

%% What an owing reason becomes for an agent that keeps no copy: the end of an accepted forward,
%% or a refusal at admission.
custody_reason(true)  -> no_custody;
custody_reason(false) -> no_custody_refused.

%% Mark the agent owed, and send it its first hold at once if the mark made a row or returned
%% one to `owed' (#10803): the hold's id is minted here, before the row is written, so
%% the row and the signal name the same one, and no first hold waits for the tick. A mark that
%% only raised a row already `owed', or that left the row alone, sends nothing. `no_custody' when
%% the row says the agent keeps no copy (the mark leaves it alone and nothing is sent: the report
%% is lost, #10803), `ok' for every other outcome.
%%
%% A give-up of an older session's entry that meets the live session's row leaves the row: the
%% replay asked of the live session sends every report the agent has had no ack for, that one
%% included (a row still `owed' or `asked' has that round to come, and a `settled' one had it). The
%% reverse is the race of #10803: the row is an OLDER session's (made by an earlier give-up, its
%% hold cast to the live session's process and not yet handled) and this entry is the LIVE
%% session's: it is owed under the live
%% session (the row is replaced, a first hold goes to the live session). This holds for a give-up
%% from either side, the upstream process for a held entry or the agent's own session for a refusal
%% at admission: the registry, not the side, says whether the session is the live one, because a
%% session that a newer one has superseded still streams for a while and still admits reports
%% (COD-04). A refusal of such a superseded session leaves the live row, is counted like any
%% refusal and sends nobody a hold. The replacement is a compare-and-swap on the EXACT row that was read
%% (yuzu_gw_guardian_store:replace_row/4), never a write over whatever is there by then: a newer
%% session that marked its own row since keeps it, and the decision is taken again from a fresh
%% read (at most ?OWE_TRIES times, then the row is left). A registry that names ANOTHER live session
%% keeps the row from being replaced (a session that is neither is not reachable; a session that
%% registers, or is found by a signal, takes the row over, yuzu_gw_agent). A registry that names NO session (an owner
%% mid-restart, UP-15, or no registry at all) cannot say which of the two sessions is the older, so
%% neither is preferred: the row, whichever it is, is taken for no session
%% (yuzu_gw_guardian_store:adopt_row/3, or for a `no_custody' row, which keeps its proof for the older
%% session only, replaced by a fresh sessionless `owed' one: silent_adopt/5) and kept owed for whichever
%% session comes back, so the
%% returning owner's stale-session clause deletes it neither when the entry is the live session's
%% and the row an older one's, nor when the row is the live session's and the entry an older one's;
%% if no session ever answers it is deleted after 120 s of absence like any row, and a new session
%% that registers takes it over and is asked (#11101). A mark never waits for the registry beyond one
%% local ETS read.
owe(AgentId, Origin) ->
    owe(AgentId, Origin, yuzu_gw_guardian_signal:new_id()).

owe(AgentId, Origin, HoldId) ->
    owe(AgentId, Origin, HoldId, ?OWE_TRIES).

owe(AgentId, Origin, HoldId, Tries) ->
    case yuzu_gw_guardian_store:mark(AgentId, Origin, erlang:monotonic_time(millisecond), HoldId) of
        {ok, Event, #{hold_id := HoldId} = Row} when Event =:= created; Event =:= returned ->
            yuzu_gw_guardian_signal:first_hold(Row);
        {ok, no_custody, none} ->
            no_custody;
        {ok, other_session, Stale} ->
            owe_other_session(AgentId, Origin, HoldId, Stale, Tries);
        _NoNewHold ->
            ok
    end.

%% The entry's session is not the row's (Stale, as mark/4 read it): by the registry, the row is the
%% entry's session's now (it is the live one), is left (another session is), or is kept for
%% whichever session comes back (none is named, or the entry names no session).
owe_other_session(AgentId, #{session := Session} = Origin, HoldId, Stale, Tries)
  when Session =/= undefined ->
    case registry_session(AgentId) of
        {live, Session} ->
            case yuzu_gw_guardian_store:replace_row(Stale, Origin, erlang:monotonic_time(millisecond),
                                                    HoldId) of
                {ok, replaced, Row} -> yuzu_gw_guardian_signal:first_hold(Row);
                stale               -> owe_again(AgentId, Origin, HoldId, Tries)
            end;
        {live, _Other} ->
            ok;
        silent ->
            silent_adopt(AgentId, Origin, HoldId, Stale, Tries)
    end;
owe_other_session(_AgentId, _Origin, _HoldId, _Stale, _Tries) ->
    ok.

%% A registry that names no session: the row is kept owed for whichever session returns. A row that
%% keeps no custody cannot be adopted (it says the agent has no copy, and that is the OLD session's
%% proof, bound to it): a report of ANOTHER session given up over it would be counted returned with
%% nothing owed, so the row is replaced by a fresh sessionless `owed' one, by a swap of exactly the
%% row read, with the new hold id and no acknowledgement and none of the old row's evidence (COD-R3-01).
%% The old session's own end then finds a sessionless row, which it leaves, and the session that
%% comes back is sent a hold on entry like for any adopted row. No hold is cast now: the registry
%% names nobody to send it to.
silent_adopt(AgentId, Origin, HoldId, #{state := no_custody} = Stale, Tries) ->
    Sessionless = Origin#{session => undefined},
    case yuzu_gw_guardian_store:replace_row(Stale, Sessionless, erlang:monotonic_time(millisecond), HoldId) of
        {ok, replaced, _Row} -> ok;
        stale                -> owe_again(AgentId, Origin, HoldId, Tries)
    end;
silent_adopt(AgentId, Origin, HoldId, Stale, Tries) ->
    case yuzu_gw_guardian_store:adopt_row(Stale, erlang:monotonic_time(millisecond), HoldId) of
        {ok, _Event, _Row} -> ok;
        no_custody         -> ok;
        stale              -> owe_again(AgentId, Origin, HoldId, Tries)
    end.

%% The row changed since it was read: decide again from what is there now, a few times.
owe_again(AgentId, Origin, HoldId, Tries) when Tries > 1 ->
    owe(AgentId, Origin, HoldId, Tries - 1);
owe_again(_AgentId, _Origin, _HoldId, _Tries) ->
    ok.

%% The session the registry names for the agent on this node, or `silent': none, or no registry.
registry_session(AgentId) ->
    case yuzu_gw_registry:lookup_local_session(AgentId) of
        {ok, {_Pid, Live}} -> {live, Live};
        _NoSession         -> silent
    end.

event_name(returned) -> forward_returned;
event_name(lost)     -> forward_lost.
