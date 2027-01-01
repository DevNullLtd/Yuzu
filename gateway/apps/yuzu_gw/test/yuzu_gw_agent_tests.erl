%%%-------------------------------------------------------------------
%%% @doc Tests for yuzu_gw_agent — gen_statem lifecycle.
%%%
%%% Mocks: yuzu_gw_upstream, telemetry.
%%% Real:  yuzu_gw_registry (needs pg + ETS).
%%%
%%% The agent sends {send_command, Cmd} to its stream_pid (the test
%%% process). Responses from the agent arrive as {stream_data, Frame}.
%%% Stream close is signalled as the atom stream_closed.
%%%
%%% Key assertions:
%%%   - Agent transitions connecting → streaming on stream_ready
%%%   - Agent dispatches commands to stream_pid
%%%   - Agent tracks pending command map
%%%   - Agent cleans up and STOPS on stream close
%%%   - Pending command waiters are notified on disconnect
%%%   - Orphaned responses are silently dropped
%%%   - Stream handler death triggers disconnect (monitor)
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_agent_tests).
-include_lib("eunit/include/eunit.hrl").

%%%===================================================================
%%% Test fixture
%%%===================================================================

%% format_status/1 shows the queued and postponed events by type only (the
%% head of the queue is the "Last event" of a terminate report); the other keys
%% pass through untouched.
format_status_reduces_events_to_their_type_test() ->
    Secret = <<"MARKER-enrollment-token">>,
    From = {self(), make_ref()},
    Status = #{state => streaming, data => not_a_data_record,
               reason => {error, badarg},
               queue => [{cast, #{enrollment_token => Secret}},
                         {{call, From}, {dispatch, Secret}},
                         {info, {tag, Secret}}, junk],
               postponed => [{cast, Secret}],
               log => []},
    Out = yuzu_gw_agent:format_status(Status),
    ?assertEqual([{cast, '$redacted'}, {{call, From}, '$redacted'},
                  {info, '$redacted'}, '$redacted'], maps:get(queue, Out)),
    ?assertEqual([{cast, '$redacted'}], maps:get(postponed, Out)),
    ?assertEqual({error, badarg}, maps:get(reason, Out)),
    ?assertEqual(streaming, maps:get(state, Out)),
    ?assertEqual('$redacted', maps:get(data, Out)),
    ?assertEqual(nomatch, binary:match(iolist_to_binary(io_lib:format("~0p", [Out])), Secret)),
    %% A queue that is not a list is not shown; an absent queue stays absent.
    ?assertEqual('$redacted', maps:get(queue, yuzu_gw_agent:format_status(#{queue => x}))),
    ?assertNot(maps:is_key(queue, yuzu_gw_agent:format_status(#{state => s}))).

agent_test_() ->
    {setup,
     fun setup/0,
     fun cleanup/1,
     [
      {"starts in streaming when stream_pid provided", fun starts_streaming/0},
      {"starts in connecting when stream_pid is undefined", fun starts_connecting/0},
      {"connecting transitions to streaming on stream_ready", fun connecting_to_streaming/0},
      {"connecting rejects dispatch", fun connecting_rejects_dispatch/0},
      {"streaming dispatches command to stream_pid", fun streaming_dispatches/0},
      {"streaming tracks pending commands", fun streaming_tracks_pending/0},
      {"streaming removes pending on terminal response", fun streaming_clears_pending/0},
      {"streaming keeps pending on RUNNING response", fun streaming_keeps_running/0},
      {"streaming forwards CommandResponse.action unchanged (registry.write audit)",
       fun streaming_forwards_action/0},
      {"streaming handles orphaned response", fun streaming_orphaned_response/0},
      {"completed duration carries the dispatched plugin, not the response's",
       fun completed_carries_dispatched_plugin/0},
      {"code_change upgrades a pending entry kept without its plugin",
       fun code_change_upgrades_legacy_pending/0},
      {"code_change upgrades a one-waiter pending entry to a waiter list",
       fun code_change_upgrades_single_waiter_pending/0},
      {"agent stops on stream_closed", fun stops_on_close/0},
      {"stream_home_id is identical on CONNECTED and DISCONNECTED (#4324)", fun stream_home_id_identical_on_connect_and_disconnect/0},
      {"agent stops on stream_error", fun stops_on_error/0},
      {"disconnect notifies pending waiters", fun disconnect_notifies_pending/0},
      {"get_info returns state", fun get_info_works/0},
      {"the owner keeps the hostname, not the whole AgentInfo",
       fun owner_keeps_hostname_not_agent_info/0},
      {"code_change reduces an old record's AgentInfo field to its hostname",
       fun code_change_reduces_agent_info_to_hostname/0},
      {"the hostname is read from a binary key, an atom key, or defaults to <<>>",
       fun hostname_key_shapes/0},
      {"code_change/4 on an old record: no owner_key, whole AgentInfo in the hostname slot",
       fun code_change_pure_pre_g1_tuple/0},
      {"#10803: hold and replay write exactly the fixed command, with a fresh non-empty id and no pending entry",
       fun signals_write_the_fixed_command/0},
      {"#10803: a signal to an agent that is not streaming is dropped and counted, never postponed, and nothing crashes",
       fun signal_to_a_connecting_agent_is_dropped/0},
      {"#10803: a signal for an agent with no session is refused and counted; only the two atoms are accepted",
       fun signal_for_no_session_and_only_two_signals/0},
      {"#10803: an answer to a signal from an agent that keeps no copy is dropped and counted, never forwarded upstream; a real command with such an id still completes",
       fun signal_reply_is_dropped_not_forwarded/0},
      {"qe2-3: an unsolicited Guardian frame is forwarded with the session's own id and peer address as its origin, and the agent id it is bound to, never a field of the frame",
       fun a_guardian_frame_is_forwarded_with_the_sessions_origin/0},
      {"#10803: held for the row's current hold id acknowledges it; another word, a stale id or a foreign id changes nothing and is counted; both key shapes read",
       fun held_acknowledges_the_current_hold/0},
      {"#10803: done for the round's id settles it when no report was given up meanwhile, and is unclean (owed again, a hold at once, a backoff) when one was; an old or foreign id changes nothing",
       fun done_settles_or_returns_the_round/0},
      {"#10803: busy returns the round to owed for 30 s; only for the round's own id",
       fun busy_holds_the_ask_back_30_s/0},
      {"#10803 (R1): a failure reply to the row's CURRENT ask id that says the agent does not know the action ends all asking: no_custody, counted, warned once; not forwarded, no pending entry",
       fun a_failure_reply_is_no_custody/0},
      {"#10803 (R1): the same words for the row's current HOLD id, and the engine-not-initialised words, end all asking too",
       fun a_failure_for_the_current_hold_is_no_custody/0},
      {"#10803 (R1, sec2-1): a failure that names an id the row does not (an older signal, a foreign gateway id) changes nothing and is counted dropped, whatever it says",
       fun a_failure_for_a_stale_id_changes_nothing/0},
      {"#10803 (R1, sec2-1): a failure for the current id that is a transient fault, not the two no-copy texts, changes nothing and is counted dropped; the agent is not told off for a passing fault",
       fun a_transient_failure_for_the_current_id_changes_nothing/0},
      {"#10803 (R1, sec2-1): a failure for the current id of a row that belongs to ANOTHER session changes nothing",
       fun a_failure_for_another_sessions_row_changes_nothing/0},
      {"COD-R01: a no-copy answer on a row that names no session makes the row that session's: another session's give-up does not read it as its own, and the session's end deletes it",
       fun a_no_custody_row_ends_with_the_session_that_proved_it/0},
      {"COD-R3-01: under a silent registry another session's give-up over a no_custody row owes the agent a fresh sessionless row, counted returned, held for the session that comes back",
       fun a_silent_registry_keeps_another_sessions_report_owed_over_a_no_custody_row/0},
      {"#10803: a replay that reaches a session that is not streaming returns the round to owed, not before 5 s",
       fun a_replay_to_a_session_not_streaming_is_released/0},
      {"#10803: a session entering streaming sends the hold of an owed row not yet acknowledged, once, with a new id on the row; an acknowledged or absent row sends nothing",
       fun streaming_entry_sends_the_unacknowledged_hold/0},
      {"R3 (UP2-4, CH2-1): a give-up of the LIVE session's entry that meets a row an older session left (its hold cast not yet handled) owes the agent under the live session: the row is the live session's and it is sent a hold, and the older session's late cast deletes nothing",
       fun a_give_up_over_a_stale_row_owes_the_live_session/0},
      {"COD-05: a hold cast that reaches the session after the replay was asked is dropped and counted stale, and the replay is written after the row's own hold",
       fun a_late_first_hold_is_fenced_and_the_hold_still_precedes_the_replay/0},
      {"#11101: a replay asked between the rebind and the new session's stream entry writes a hold first",
       fun a_replay_asked_between_rebind_and_stream_entry_writes_a_hold_first/0},
      {"COD-05: a hold for a row that is no longer owed, a hold the row has replaced, a replay the row no longer names and a hold already written are each dropped and counted, nothing is written",
       fun a_signal_the_row_no_longer_wants_is_dropped_and_counted/0},
      {"COD-05: the hold written for an unclean done is remembered, so its own late cast is not written twice",
       fun the_hold_of_an_unclean_done_is_not_written_twice/0},
      {"R3: a give-up of an OLDER session's entry that meets the live session's row changes nothing (the live session's replay covers it); one for a session that is not live either changes nothing",
       fun a_give_up_of_an_older_entry_leaves_the_live_row/0},
      {"COD-04: a refusal at admission of a SUPERSEDED session, while the registry names another live session, leaves the live session's row, is still counted, and sends no hold",
       fun a_superseded_sessions_refusal_leaves_the_live_row/0},
      {"COD-04: a refusal at admission of a session whose owner the registry does not name takes the other session's row for no session (kept owed), as an upstream give-up does",
       fun a_refusal_while_the_registry_is_silent_adopts_the_row/0},
      {"COD-04: a refusal at admission of the LIVE session over an older session's row replaces it and sends the live session its hold",
       fun the_live_sessions_refusal_replaces_an_older_row/0},
      {"R3 (sec3-2, G8-4 B): the rebind replaces exactly the older session's row it read; a row a newer session wrote between the registry read and the write is left, and the newer session's own give-up stays owed",
       fun the_rebind_never_overwrites_a_row_written_after_it_was_read/0},
      {"R3 (sec3-2): a row the older session raised while the rebind was reading the registry is read again and still replaced, so the live session's report is owed",
       fun a_row_changed_while_the_rebind_reads_is_read_again/0},
      {"R3 (mirror of G8-4 A): while the registry is silent (owner mid-restart, or the registry down) an OLDER session's entry given up over the LIVE session's row does not turn that row into the older session's: the returning owner still holds it",
       fun a_silent_registry_does_not_let_an_older_entry_take_the_live_row/0},
      {"R3 (qe8-2): a row that changes under every registry read is read three times, then left as it is (no loop, no overwrite)",
       fun a_row_that_changes_under_every_read_is_read_three_times_then_left/0},
      {"R3 (G8-4 A): a give-up of an entry whose session the registry does not name (its owner is mid-restart) keeps an older session's row owed for whichever session returns (the row takes no session), so the older session's stale clause cannot delete it with nothing owed",
       fun a_give_up_while_the_owner_restarts_keeps_the_row_owed/0},
      {"#11101: a returned report of an agent with no ack is asked for again after it reconnects: the owed row is bound to the new session, held and replayed",
       fun a_reconnect_keeps_the_owed_row_and_asks_the_new_session/0},
      {"#11101: a rebound row forgets the old session's hold: a late held from it is ignored and the new session, once it streams, is sent its own",
       fun a_rebound_row_forgets_the_old_sessions_hold/0},
      {"#11101: a takeover that loses its swap reads the row again",
       fun a_takeover_that_loses_its_swap_reads_again/0},
      {"#11101: a signal for another session's asked row binds it owed with no replay floor",
       fun a_signal_for_another_sessions_asked_row_sets_no_replay_floor/0},
      {"#11101: the end of the session keeps its owed row, and a round that was out goes back to owed, not asked again before the replay floor",
       fun session_end_keeps_the_owed_row/0},
      {"#11101: a reconnect during a replay round binds the row to the new session, owed; reconnect churn keeps one row and asks no sooner than the floor",
       fun reconnect_churn_keeps_one_row_and_respects_the_replay_floor/0},
      {"#11101: an agent that answered it keeps no copy, or a settled row, leaves no row behind after a reconnect",
       fun a_reconnect_drops_a_row_that_owes_nothing/0},
      {"#11101: a row of an agent that never comes back is deleted after 600 s without a session, counted absent",
       fun a_row_of_an_agent_that_never_returns_is_reaped/0},
      {"#10803: a superseded session ending later does not clear the row of the live session",
       fun superseded_session_end_keeps_the_new_rows/0},
      {"UP3-4: a session's end leaves a row that names no session; only the owner of a row may drop it",
       fun a_session_end_leaves_a_row_that_names_no_session/0},
      {"#11101: a session's end deletes its no_custody row and counts no drop",
       fun a_session_end_deletes_its_no_custody_row/0},
      {"#11101: a signal for another session's row binds it to the live session, which is sent its hold, not that signal",
       fun a_signal_for_another_session_takes_the_row_and_sends_its_hold/0},
      {"#10803: a row of the live session is never deleted by a stale signal",
       fun a_stale_signal_does_not_delete_the_live_row/0},
      {"#11101: a session entering streaming takes over a row left by an older session",
       fun entering_streaming_takes_a_row_of_an_older_session/0},
      {"#11101: the end of a session leaves another session's row, and its own; the next registration takes it",
       fun session_end_leaves_rows_for_the_next_session/0},
      {"F-3: a session superseded before its stream is ready leaves the live session's row, and a live one takes over an older session's",
       fun entering_streaming_takes_a_row_only_while_the_registry_names_the_session/0},
      {"F-3: a session superseded while it registers leaves the live session's row, and a live one takes over an earlier one's",
       fun registering_takes_a_row_only_while_the_registry_names_the_session/0},
      {"F-3: a signal that reaches a superseded session for another session's row leaves it, a live one takes it over",
       fun a_signal_for_another_sessions_row_is_taken_only_by_the_live_session/0},
      {"stream handler death triggers disconnect", fun stream_handler_death/0},
      {"stream handler death in connecting state", fun stream_handler_death_connecting/0},
      {"HA WS-4 4.4: reannounce for the CURRENT session re-sends CONNECTED",
       fun reannounce_same_session_resends_connected/0},
      {"HA WS-4 4.4: reannounce for a DIFFERENT (superseded) session is ignored",
       fun reannounce_different_session_ignored/0}
     ]}.

setup() ->
    %% Ensure pg + a real registry under its registered name. The helper
    %% navigates both #336 hazards: a mock_loop impostor left by
    %% health_nf_tests (which would hang register_agent), and the
    %% orphaned-but-not-yet-reaped registry whose still-owned named ETS
    %% tables crash a fresh start_link's init/1 (issue #1403).
    yuzu_gw_test_registry:ensure(),
    %% Clean up stale mocks from prior modules.
    catch meck:unload(yuzu_gw_upstream),
    catch meck:unload(telemetry),
    %% Fail loud at the boundary if a prior test leaked the real
    %% yuzu_gw_upstream gen_server. Otherwise the meck stub installed
    %% below would silently coexist with the registered process and
    %% the next test would time out opaquely. See issue #336.
    ?assertEqual(undefined, whereis(yuzu_gw_upstream)),
    %% Mock external deps.
    meck:new(yuzu_gw_upstream, [non_strict, no_link]),
    meck:expect(yuzu_gw_upstream, notify_stream_status,
                fun(_, _, _, _, _) -> ok end),
    meck:new(telemetry, [passthrough, no_link]),
    meck:expect(telemetry, execute, fun(_, _, _) -> ok end),
    ok.

cleanup(_) ->
    meck:unload([yuzu_gw_upstream, telemetry]),
    ok.

%%%===================================================================
%%% Tests
%%%===================================================================

starts_streaming() ->
    %% self() as stream_pid → starts in streaming state
    {Pid, _} = start_agent(<<"ss-1">>, self()),
    {ok, Info} = yuzu_gw_agent:get_info(Pid),
    ?assertEqual(streaming, maps:get(state, Info)),
    stop_agent(Pid).

starts_connecting() ->
    %% undefined stream_pid → starts in connecting state
    {Pid, _} = start_agent(<<"sc-1">>, undefined),
    {ok, Info} = yuzu_gw_agent:get_info(Pid),
    ?assertEqual(connecting, maps:get(state, Info)),
    stop_agent(Pid).

connecting_to_streaming() ->
    {Pid, _} = start_agent(<<"cts-1">>, undefined),
    {ok, Info1} = yuzu_gw_agent:get_info(Pid),
    ?assertEqual(connecting, maps:get(state, Info1)),
    %% stream_ready transitions to streaming.
    gen_statem:cast(Pid, {stream_ready, self()}),
    timer:sleep(20),
    {ok, Info2} = yuzu_gw_agent:get_info(Pid),
    ?assertEqual(streaming, maps:get(state, Info2)),
    stop_agent(Pid).

connecting_rejects_dispatch() ->
    {Pid, AgentId} = start_agent(<<"cr-1">>, undefined),
    Ref = make_ref(),
    yuzu_gw_agent:dispatch(Pid, #{command_id => <<"c1">>}, {self(), Ref}),
    receive
        {command_error, Ref, AgentId, not_connected} -> ok
    after 1000 ->
        ?assert(false, "Expected command_error not_connected")
    end,
    stop_agent(Pid).

streaming_dispatches() ->
    %% The agent sends {send_command, Cmd} to our process (stream_pid = self()).
    {Pid, _} = start_agent(<<"sd-1">>, self()),
    Ref = make_ref(),
    Cmd = #{command_id => <<"cmd-1">>, plugin => <<"svc">>, action => <<"list">>},
    yuzu_gw_agent:dispatch(Pid, Cmd, {self(), Ref}),
    receive
        {send_command, ReceivedCmd} ->
            ?assertEqual(<<"cmd-1">>, maps:get(command_id, ReceivedCmd,
                                               maps:get(<<"command_id">>, ReceivedCmd, undefined)))
    after 1000 ->
        ?assert(false, "Expected {send_command, Cmd} from agent")
    end,
    stop_agent(Pid).

streaming_tracks_pending() ->
    {Pid, _} = start_agent(<<"stp-1">>, self()),
    Ref = make_ref(),
    Cmd = #{command_id => <<"cmd-p1">>, plugin => <<"svc">>},
    yuzu_gw_agent:dispatch(Pid, Cmd, {self(), Ref}),
    %% Drain the send_command message so our mailbox doesn't accumulate.
    receive {send_command, _} -> ok after 1000 -> ok end,
    timer:sleep(20),
    {ok, Info} = yuzu_gw_agent:get_info(Pid),
    ?assertEqual(1, maps:get(pending_cmds, Info)),
    stop_agent(Pid).

streaming_clears_pending() ->
    {Pid, _} = start_agent(<<"scp-1">>, self()),
    FanoutRef = make_ref(),
    Cmd = #{command_id => <<"cmd-c1">>, plugin => <<"svc">>},
    yuzu_gw_agent:dispatch(Pid, Cmd, {self(), FanoutRef}),
    receive {send_command, _} -> ok after 1000 -> ok end,
    %% Simulate terminal response arriving at the agent process.
    Pid ! {stream_data, #{command_id => <<"cmd-c1">>, status => 'SUCCESS'}},
    receive
        {command_response, FanoutRef, _, _} -> ok
    after 1000 ->
        ?assert(false, "Expected command_response")
    end,
    timer:sleep(20),
    {ok, Info} = yuzu_gw_agent:get_info(Pid),
    ?assertEqual(0, maps:get(pending_cmds, Info)),
    stop_agent(Pid).

streaming_keeps_running() ->
    {Pid, _} = start_agent(<<"skr-1">>, self()),
    FanoutRef = make_ref(),
    Cmd = #{command_id => <<"cmd-r1">>, plugin => <<"svc">>},
    yuzu_gw_agent:dispatch(Pid, Cmd, {self(), FanoutRef}),
    receive {send_command, _} -> ok after 1000 -> ok end,
    %% RUNNING status should NOT clear pending.
    Pid ! {stream_data, #{command_id => <<"cmd-r1">>, status => 'RUNNING'}},
    timer:sleep(20),
    {ok, Info} = yuzu_gw_agent:get_info(Pid),
    ?assertEqual(1, maps:get(pending_cmds, Info)),
    stop_agent(Pid).

%% A CommandResponse carries `plugin' only on the Guardian side channel; a
%% reply to a dispatched command decodes it as the proto3 default <<>>. The
%% duration histogram must be labelled with the plugin the command was
%% DISPATCHED for (what yuzu_gw_commands_dispatched_total uses), so the two
%% series join; reading the response's field labelled every reply plugin="".
completed_carries_dispatched_plugin() ->
    {Pid, _} = start_agent(<<"ccp-1">>, self()),
    FanoutRef = make_ref(),
    meck:reset(telemetry),
    yuzu_gw_agent:dispatch(Pid, #{command_id => <<"cmd-cp1">>, plugin => <<"svc">>},
                           {self(), FanoutRef}),
    receive {send_command, _} -> ok after 1000 -> ok end,
    Pid ! {stream_data, #{command_id => <<"cmd-cp1">>, status => 'SUCCESS',
                          plugin => <<>>, action => <<>>}},
    receive {command_response, FanoutRef, _, _} -> ok
    after 1000 -> ?assert(false, "Expected command_response")
    end,
    _ = sys:get_state(Pid),
    Events = [{E, Meta} || {_, {telemetry, execute, [E, _, Meta]}, _}
                               <- meck:history(telemetry),
                           E =:= [yuzu, gw, command, dispatched]
                               orelse E =:= [yuzu, gw, command, completed]],
    ?assertMatch([{[yuzu, gw, command, dispatched], #{plugin := <<"svc">>}},
                  {[yuzu, gw, command, completed],
                   #{plugin := <<"svc">>, status := 'SUCCESS'}}], Events),
    stop_agent(Pid).

%% A pending entry written by a version that did not keep the plugin is a
%% 3-tuple; after code_change/4 it completes (labelled unknown) instead of
%% crashing the agent process on the 4-tuple match.
code_change_upgrades_legacy_pending() ->
    {Pid, _} = start_agent(<<"ccl-1">>, self()),
    FanoutRef = make_ref(),
    yuzu_gw_agent:dispatch(Pid, #{command_id => <<"cmd-l1">>, plugin => <<"svc">>},
                           {self(), FanoutRef}),
    receive {send_command, _} -> ok after 1000 -> ok end,
    %% Rewrite the entry to the old 3-tuple shape: the pending map is the
    %% only field of the data record holding the key <<"cmd-l1">>.
    Downgrade = fun(#{<<"cmd-l1">> := {[{R, F}], T, _Plugin}} = M) -> M#{<<"cmd-l1">> := {R, F, T}};
                   (Other) -> Other
                end,
    _ = sys:replace_state(Pid, fun({St, Data}) ->
                                       Fields = [Downgrade(E) || E <- tuple_to_list(Data)],
                                       {St, list_to_tuple(Fields)}
                               end),
    ok = sys:suspend(Pid),
    ok = sys:change_code(Pid, yuzu_gw_agent, old_vsn, []),
    ok = sys:resume(Pid),
    meck:reset(telemetry),
    Pid ! {stream_data, #{command_id => <<"cmd-l1">>, status => 'SUCCESS'}},
    receive {command_response, FanoutRef, _, _} -> ok
    after 1000 -> ?assert(false, "Expected command_response")
    end,
    _ = sys:get_state(Pid),
    ?assert(is_process_alive(Pid)),
    ?assertMatch([#{plugin := <<"unknown">>}],
                 [Meta || {_, {telemetry, execute, [[yuzu, gw, command, completed], _, Meta]}, _}
                              <- meck:history(telemetry)]),
    stop_agent(Pid).

%% A pending entry from before waiter lists (one waiter, with the plugin) is
%% upgraded to a list of one and keeps its plugin.
code_change_upgrades_single_waiter_pending() ->
    {Pid, _} = start_agent(<<"ccl-2">>, self()),
    FanoutRef = make_ref(),
    yuzu_gw_agent:dispatch(Pid, #{command_id => <<"cmd-l2">>, plugin => <<"svc">>},
                           {self(), FanoutRef}),
    receive {send_command, _} -> ok after 1000 -> ok end,
    Downgrade = fun(#{<<"cmd-l2">> := {[{R, F}], T, P}} = M) -> M#{<<"cmd-l2">> := {R, F, T, P}};
                   (Other) -> Other
                end,
    _ = sys:replace_state(Pid, fun({St, Data}) ->
                                       Fields = [Downgrade(E) || E <- tuple_to_list(Data)],
                                       {St, list_to_tuple(Fields)}
                               end),
    ok = sys:suspend(Pid),
    ok = sys:change_code(Pid, yuzu_gw_agent, old_vsn, []),
    ok = sys:resume(Pid),
    meck:reset(telemetry),
    Pid ! {stream_data, #{command_id => <<"cmd-l2">>, status => 'SUCCESS'}},
    receive {command_response, FanoutRef, _, _} -> ok
    after 1000 -> ?assert(false, "Expected command_response")
    end,
    _ = sys:get_state(Pid),
    ?assertMatch([#{plugin := <<"svc">>}],
                 [Meta || {_, {telemetry, execute, [[yuzu, gw, command, completed], _, Meta]}, _}
                              <- meck:history(telemetry)]),
    stop_agent(Pid).

%% CommandResponse.action (field 8) is what the server's registry.write audit hook keys on for a
%% gateway-connected agent, so an ordinary response frame must reach the waiting caller with it
%% intact, on a RUNNING frame and on the terminal one. The Guardian-shaped wire test does not cover
%% this hop (unsolicited "__guard__" frames carry no command_id and are intercepted before it).
streaming_forwards_action() ->
    {Pid, _} = start_agent(<<"sfa-1">>, self()),
    FanoutRef = make_ref(),
    CmdId = <<"registry-0123456789abcdef">>,
    yuzu_gw_agent:dispatch(Pid, #{command_id => CmdId, plugin => <<"registry">>},
                           {self(), FanoutRef}),
    receive {send_command, _} -> ok after 1000 -> ok end,
    Pid ! {stream_data, #{command_id => CmdId, status => 'RUNNING',
                          output => <<"audit|op=set_value">>, action => <<"set_value">>}},
    receive
        {command_response, FanoutRef, _, Running} ->
            ?assertEqual(<<"set_value">>, maps:get(action, Running, undefined))
    after 1000 ->
        ?assert(false, "Expected the RUNNING command_response")
    end,
    Pid ! {stream_data, #{command_id => CmdId, status => 'SUCCESS', action => <<"set_value">>}},
    receive
        {command_response, FanoutRef, _, Terminal} ->
            ?assertEqual(<<"set_value">>, maps:get(action, Terminal, undefined))
    after 1000 ->
        ?assert(false, "Expected the terminal command_response")
    end,
    stop_agent(Pid).

streaming_orphaned_response() ->
    {Pid, _} = start_agent(<<"sor-1">>, self()),
    %% Send response for a command we never dispatched — should not crash.
    Pid ! {stream_data, #{command_id => <<"no-such-cmd">>, status => 'SUCCESS'}},
    timer:sleep(20),
    ?assert(is_process_alive(Pid)),
    stop_agent(Pid).

%% #10803: the command is the three keys of the plan and nothing else, so no request,
%% upstream answer or agent value reaches it; the id is the gateway's own, never empty.
signals_write_the_fixed_command() ->
    with_store(fun signals_write_the_fixed_command_/0).

signals_write_the_fixed_command_() ->
    {Pid, AgentId} = start_agent(<<"sig-1">>, self()),
    meck:reset(telemetry),
    HoldId = yuzu_gw_guardian_signal:new_id(),
    ok = want_signal(AgentId, hold, HoldId, HoldId),
    ok = yuzu_gw_agent:guardian_signal(AgentId, hold, HoldId, false, undefined),
    HoldCmd = receive {send_command, C1} -> C1 after 1000 -> ?assert(false, no_hold) end,
    ReplayId = yuzu_gw_guardian_signal:new_id(),
    ok = want_signal(AgentId, replay, ReplayId, HoldId),
    ok = yuzu_gw_agent:guardian_signal(AgentId, replay, ReplayId, true, undefined),
    ReplayCmd = receive {send_command, C2} -> C2 after 1000 -> ?assert(false, no_replay) end,
    ?assertEqual([action, command_id, plugin], lists:sort(maps:keys(HoldCmd))),
    ?assertEqual([action, command_id, plugin], lists:sort(maps:keys(ReplayCmd))),
    ?assertMatch(#{plugin := <<"__guard__">>, action := <<"hold">>}, HoldCmd),
    ?assertMatch(#{plugin := <<"__guard__">>, action := <<"replay">>}, ReplayCmd),
    [?assertMatch(<<"gwg-", _, _/binary>>, maps:get(command_id, C)) || C <- [HoldCmd, ReplayCmd]],
    ?assertNotEqual(maps:get(command_id, HoldCmd), maps:get(command_id, ReplayCmd)),
    %% it encodes with the vendored proto: the fields reach the wire
    Bin = iolist_to_binary(agent_pb:encode_msg(HoldCmd, 'yuzu.agent.v1.CommandRequest')),
    ?assertMatch(#{command_id := <<"gwg-", _/binary>>, plugin := <<"__guard__">>,
                   action := <<"hold">>},
                 agent_pb:decode_msg(Bin, 'yuzu.agent.v1.CommandRequest')),
    %% no pending entry: nobody waits for an answer
    {ok, Info} = yuzu_gw_agent:get_info(Pid),
    ?assertEqual(0, maps:get(pending_cmds, Info)),
    Sent = [Meta || {_, {telemetry, execute, [[yuzu, gw, guardian, signal_sent], _, Meta]}, _}
                        <- meck:history(telemetry)],
    ?assertEqual([#{signal => hold, resent => false}, #{signal => replay, resent => true}], Sent),
    stop_agent(Pid).

signal_to_a_connecting_agent_is_dropped() ->
    {Pid, AgentId} = start_agent(<<"sig-2">>, undefined),
    meck:reset(telemetry),
    ok = yuzu_gw_agent:guardian_signal(AgentId, hold, yuzu_gw_guardian_signal:new_id(), false, undefined),
    {ok, Info} = yuzu_gw_agent:get_info(Pid),
    ?assertEqual(connecting, maps:get(state, Info)),
    ?assertEqual([#{reason => not_streaming}],
                 [Meta || {_, {telemetry, execute, [[yuzu, gw, guardian, signal_not_sent], _, Meta]}, _}
                              <- meck:history(telemetry)]),
    %% it was dropped, not postponed: streaming starts and nothing is written
    gen_statem:cast(Pid, {stream_ready, self()}),
    {ok, Info2} = yuzu_gw_agent:get_info(Pid),
    ?assertEqual(streaming, maps:get(state, Info2)),
    receive {send_command, _} -> ?assert(false, postponed_signal_was_sent) after 50 -> ok end,
    stop_agent(Pid).

signal_for_no_session_and_only_two_signals() ->
    meck:reset(telemetry),
    ?assertEqual({error, no_session}, yuzu_gw_agent:guardian_signal(<<"sig-nobody">>, hold, yuzu_gw_guardian_signal:new_id(), false, undefined)),
    ?assertEqual([#{reason => no_session}],
                 [Meta || {_, {telemetry, execute, [[yuzu, gw, guardian, signal_not_sent], _, Meta]}, _}
                              <- meck:history(telemetry)]),
    {Pid, AgentId} = start_agent(<<"sig-3">>, self()),
    [?assertError(function_clause, yuzu_gw_agent:guardian_signal(AgentId, Other, yuzu_gw_guardian_signal:new_id(), false, undefined))
     || Other <- [push_rules, <<"hold">>, "replay", get_status, undefined]],
    ?assertError(function_clause, yuzu_gw_agent:guardian_signal(AgentId, hold, yuzu_gw_guardian_signal:new_id(), perhaps, undefined)),
    receive {send_command, _} -> ?assert(false, unexpected_command) after 50 -> ok end,
    stop_agent(Pid).

%% An agent that does not know the signals answers "unknown __guard__ action" with the
%% command id it was sent. A reply with a non-empty id is not a Guardian event, so it must
%% not be forwarded upstream; and it is not an orphan the session logs as a fault.
signal_reply_is_dropped_not_forwarded() ->
    with_store(fun signal_reply_is_dropped_not_forwarded_/0).

signal_reply_is_dropped_not_forwarded_() ->
    meck:expect(yuzu_gw_upstream, forward_guardian_message, fun(_, _, _) -> ok end),
    {Pid, AgentId} = start_agent(<<"sig-4">>, self()),
    ReplayId = yuzu_gw_guardian_signal:new_id(),
    ok = want_signal(AgentId, replay, ReplayId, yuzu_gw_guardian_signal:new_id()),
    ok = yuzu_gw_agent:guardian_signal(AgentId, replay, ReplayId, false, undefined),
    %% the row's hold goes first (COD-05), then the replay
    receive {send_command, #{action := <<"hold">>}} -> ok after 1000 -> ?assert(false, no_hold) end,
    #{command_id := Id} = receive {send_command, C} -> C after 1000 -> ?assert(false, no_cmd) end,
    meck:reset(telemetry),
    Pid ! {stream_data, #{command_id => Id, plugin => <<"__guard__">>, status => 'FAILED',
                          error => <<"unknown __guard__ action">>}},
    {ok, _} = yuzu_gw_agent:get_info(Pid),
    ?assertEqual(0, meck:num_calls(yuzu_gw_upstream, forward_guardian_message, '_')),
    ?assertEqual(1, length([x || {_, {telemetry, execute,
                                      [[yuzu, gw, guardian, signal_reply_dropped], _, _]}, _}
                                     <- meck:history(telemetry)])),
    %% the same id as a DISPATCHED command is that command's reply, not a dropped one
    FanoutRef = make_ref(),
    yuzu_gw_agent:dispatch(Pid, #{command_id => <<"gwg-from-the-server">>, plugin => <<"svc">>},
                           {self(), FanoutRef}),
    receive {send_command, _} -> ok after 1000 -> ?assert(false, no_dispatch) end,
    meck:reset(telemetry),
    Pid ! {stream_data, #{command_id => <<"gwg-from-the-server">>, status => 'SUCCESS'}},
    receive {command_response, FanoutRef, _, _} -> ok
    after 1000 -> ?assert(false, "Expected the dispatched command's reply")
    end,
    ?assertEqual([], [x || {_, {telemetry, execute,
                                [[yuzu, gw, guardian, signal_reply_dropped], _, _]}, _}
                               <- meck:history(telemetry)]),
    meck:delete(yuzu_gw_upstream, forward_guardian_message, 3),
    stop_agent(Pid).

%% qe2-3 (g3-qe): the origin stamped at the intercept site decides which session a later give-up of
%% the held entry belongs to (#10803), and nothing pinned it: dropping it, swapping the two
%% or reading them from the frame all passed. The session id and the peer address here are
%% distinct from each other and from every field of the frame.
a_guardian_frame_is_forwarded_with_the_sessions_origin() ->
    meck:expect(yuzu_gw_upstream, forward_guardian_message, fun(_, _, _) -> ok end),
    AgentId = <<"orig-1">>,
    Args = #{agent_id   => AgentId,
             session_id => <<"sess-orig-1">>,
             stream_pid => self(),
             agent_info => #{plugins => [#{name => <<"svc">>}]},
             peer_addr  => <<"203.0.113.7">>},
    {ok, Pid} = yuzu_gw_agent:start_link(Args),
    unlink(Pid),
    Frame = #{plugin => <<"__guard__">>, action => <<"event">>, payload => <<"p">>,
              agent_id => <<"someone-else">>, session => <<"sess-from-the-frame">>,
              peer => <<"198.51.100.9">>},
    Pid ! {stream_data, Frame},
    {ok, _} = yuzu_gw_agent:get_info(Pid),
    ?assertEqual([[AgentId, Frame, #{session => <<"sess-orig-1">>, peer => <<"203.0.113.7">>}]],
                 [A || {_, {yuzu_gw_upstream, forward_guardian_message, A}, _}
                           <- meck:history(yuzu_gw_upstream)]),
    meck:reset(yuzu_gw_upstream),
    meck:delete(yuzu_gw_upstream, forward_guardian_message, 3),
    stop_agent(Pid).

%% The hold table is owned by a helper process, as the supervisor owns it in production.
with_store(Fun) ->
    Test = self(),
    Owner = spawn(fun() ->
        yuzu_gw_guardian_store:delete_table(),
        ok = yuzu_gw_guardian_store:ensure_table(),
        Test ! {store_ready, self()},
        receive stop -> ok end
    end),
    receive {store_ready, Owner} -> ok after 5000 -> ?assert(false, store_not_ready) end,
    try Fun()
    after
        MRef = monitor(process, Owner),
        Owner ! stop,
        receive {'DOWN', MRef, process, Owner, _} -> ok after 5000 -> ok end
    end.

owed_state(AgentId) ->
    case yuzu_gw_guardian_store:owed(AgentId) of
        none          -> none;
        #{state := S} -> S
    end.

%% #11101. An agent that has had no ack resends nothing by itself after a reconnect (the direct
%% path, or a report lost before the first ack), so the gateway's owed row is the only thing left
%% that asks. It must survive the old session's end and the new registration, be bound to the new
%% session, and be replayed to it.
a_reconnect_keeps_the_owed_row_and_asks_the_new_session() ->
    with_store(fun() ->
        meck:expect(yuzu_gw_upstream, forward_guardian_message, fun(_, _, _) -> ok end),
        AgentId = <<"own-1">>,
        A = start_session(AgentId, <<"sess-A">>, self()),
        ok = yuzu_gw_guardian:give_up(AgentId, ttl, 1,
                                      #{session => <<"sess-A">>, peer => <<"p">>, from => upstream}),
        ok = drain_commands(),
        meck:reset(telemetry),
        A ! stream_closed,
        ok = wait_for_death(A, 2000),
        ?assertEqual(owed, owed_state(AgentId)),
        B = start_session(AgentId, <<"sess-B">>, self()),
        ?assertMatch(#{session := <<"sess-B">>, state := owed}, yuzu_gw_guardian_store:owed(AgentId)),
        receive {send_command, #{action := <<"hold">>}} -> ok
        after 1000 -> ?assert(false, no_hold_on_the_new_session) end,
        _ = yuzu_gw_guardian_signal:tick(erlang:monotonic_time(millisecond), open_gate(),
                                         yuzu_gw_guardian_signal:new()),
        receive {send_command, #{action := <<"replay">>}} -> ok
        after 1000 -> ?assert(false, no_replay_on_the_new_session) end,
        ?assertEqual([], owed_dropped_reasons()),
        stop_agent(B)
    end).

open_gate() -> #{held => 0, bytes => 0, max => 100000000, max_bytes => 1 bsl 50}.

drain_commands() ->
    receive {send_command, _} -> drain_commands()
    after 50 -> ok
    end.

session_end_keeps_the_owed_row() ->
    with_store(fun() ->
        [begin
             {Pid, AgentId} = start_agent(Id, self()),
             ok = mark_own_row(AgentId),
             meck:reset(telemetry),
             End(Pid),
             ok = wait_for_death(Pid, 2000),
             ?assertEqual(owed, owed_state(AgentId)),
             ?assertEqual([], owed_dropped_reasons())
         end || {Id, End} <- [{<<"own-2">>, fun(P) -> P ! stream_closed end},
                              {<<"own-3">>, fun(P) -> P ! {stream_error, boom} end},
                              {<<"own-4">>, fun(P) -> yuzu_gw_agent:disconnect(P) end}]],
        %% a replayed row: the round is over with the session
        {Pid5, Id5} = start_agent(<<"own-5">>, self()),
        ok = mark_own_row(Id5),
        {ok, _} = yuzu_gw_guardian_store:ask(Id5, <<"gwg-test-ask">>, 1000),
        Pid5 ! stream_closed,
        ok = wait_for_death(Pid5, 2000),
        Floor = yuzu_gw_guardian_constants:replay_floor_ms(),
        ?assertMatch(#{state := owed, ask_id := undefined, not_before_ms := N} when N =:= 1000 + Floor,
                     yuzu_gw_guardian_store:owed(Id5)),
        ?assertEqual(0, yuzu_gw_guardian_store:asked_count())
    end).

reconnect_churn_keeps_one_row_and_respects_the_replay_floor() ->
    with_store(fun() ->
        AgentId = <<"churn-1">>,
        A = start_session(AgentId, <<"sess-0">>, self()),
        Asked = erlang:monotonic_time(millisecond),
        ok = yuzu_gw_guardian_store:mark_owed(AgentId, #{session => <<"sess-0">>, peer => <<"p">>,
                                                          from => session}, Asked),
        {ok, _} = yuzu_gw_guardian_store:ask(AgentId, yuzu_gw_guardian_signal:new_id(), Asked),
        %% each new session registers while the old one is still alive (the order of a fast reconnect)
        {Pids, Last} =
            lists:mapfoldl(fun(N, _) ->
                                   S = <<"sess-", (integer_to_binary(N))/binary>>,
                                   {start_session(AgentId, S, self()), S}
                           end, undefined, lists:seq(1, 5)),
        Floor = yuzu_gw_guardian_constants:replay_floor_ms(),
        ?assertMatch(#{session := Last, state := owed, ask_id := undefined, not_before_ms := N}
                         when N =:= Asked + Floor, yuzu_gw_guardian_store:owed(AgentId)),
        ?assertEqual(1, yuzu_gw_guardian_store:owed_count()),
        ?assertEqual([], yuzu_gw_guardian_store:owed_ready(Asked + Floor - 1, infinity)),
        ?assertEqual([AgentId], yuzu_gw_guardian_store:owed_ready(Asked + Floor, infinity)),
        [stop_agent(P) || P <- [A | Pids]],
        ok = drain_commands()
    end).

a_reconnect_drops_a_row_that_owes_nothing() ->
    with_store(fun() ->
        [begin
             A = start_session(AgentId, <<"sess-A">>, self()),
             mark_row_for(AgentId, <<"sess-A">>),
             true = ets:update_element(yuzu_gw_guardian_hold, {owed, AgentId}, {2, State}),
             meck:reset(telemetry),
             %% registered while the old session still lives, so its end cannot be what deletes it
             B = start_session(AgentId, <<"sess-B">>, self()),
             ?assertEqual(none, owed_state(AgentId)),
             ?assertEqual([], owed_dropped_reasons()),
             stop_agent(A), stop_agent(B)
         end || {AgentId, State} <- [{<<"nothing-1">>, no_custody}, {<<"nothing-2">>, settled}]],
        ok = drain_commands()
    end).

a_row_of_an_agent_that_never_returns_is_reaped() ->
    with_store(fun() ->
        {Pid, AgentId} = start_agent(<<"gone-1">>, self()),
        ok = mark_own_row(AgentId),
        meck:reset(telemetry),
        Pid ! stream_closed,
        ok = wait_for_death(Pid, 2000),
        ok = wait_for_registry_gone(AgentId),
        Now = erlang:monotonic_time(millisecond),
        Sig = yuzu_gw_guardian_signal:tick(Now, open_gate(), yuzu_gw_guardian_signal:new()),
        ?assertEqual(owed, owed_state(AgentId)),
        Sig2 = yuzu_gw_guardian_signal:tick(Now + yuzu_gw_guardian_signal:absent_ms(), open_gate(), Sig),
        ?assertEqual(owed, owed_state(AgentId)),
        _ = yuzu_gw_guardian_signal:tick(Now + yuzu_gw_guardian_signal:owed_absent_ms(), open_gate(), Sig2),
        ?assertEqual(none, owed_state(AgentId)),
        ?assertEqual([absent], owed_dropped_reasons())
    end).

%% #11101. The cast carries the session id of the row; a session that is not it (the agent
%% reconnected, the row belongs to the old session) takes the row over, only if it is still that
%% session's, writes its own hold and not the signal that was cast.
a_signal_for_another_session_takes_the_row_and_sends_its_hold() ->
    with_store(fun() ->
        {Pid, AgentId} = start_agent(<<"own-7">>, self()),
        Old = <<"an-older-session">>,
        Live = <<"sess-own-7">>,
        %% an older session's entry given up after this session registered, with no row before it
        ok = yuzu_gw_guardian_store:mark_owed(AgentId, #{session => Old, peer => <<"p">>,
                                                          from => upstream}, 0),
        meck:reset(telemetry),
        Sent = yuzu_gw_guardian_signal:new_id(),
        ok = yuzu_gw_agent:guardian_signal(AgentId, replay, Sent, false, Old),
        {ok, _} = yuzu_gw_agent:get_info(Pid),
        receive {send_command, #{action := <<"hold">>, command_id := HoldId}} ->
                    ?assertMatch(#{session := Live, state := owed, hold_id := HoldId},
                                 yuzu_gw_guardian_store:owed(AgentId))
        after 1000 -> ?assert(false, no_hold)
        end,
        receive {send_command, _} -> ?assert(false, written_for_a_stale_session) after 50 -> ok end,
        ?assertEqual([], owed_dropped_reasons()),
        stop_agent(Pid)
    end).

a_stale_signal_does_not_delete_the_live_row() ->
    with_store(fun() ->
        {Pid, AgentId} = start_agent(<<"own-8">>, self()),
        Live = <<"sess-own-8">>,
        ok = yuzu_gw_guardian_store:mark_owed(AgentId, #{session => Live, peer => <<"p">>,
                                                          from => session}, 0),
        meck:reset(telemetry),
        %% a signal cast for the old session that arrives after the live one marked its own row
        ok = yuzu_gw_agent:guardian_signal(AgentId, replay, yuzu_gw_guardian_signal:new_id(), false, <<"an-older-session">>),
        {ok, _} = yuzu_gw_agent:get_info(Pid),
        receive {send_command, _} -> ?assert(false, written_for_a_stale_session) after 50 -> ok end,
        ?assertMatch(#{session := Live, state := owed}, yuzu_gw_guardian_store:owed(AgentId)),
        %% and its own session's signal is written
        HoldId = yuzu_gw_guardian_signal:new_id(),
        {ok, _} = yuzu_gw_guardian_store:stamp_hold(yuzu_gw_guardian_store:owed(AgentId), HoldId, 1),
        ok = yuzu_gw_agent:guardian_signal(AgentId, hold, HoldId, false, Live),
        receive {send_command, #{action := <<"hold">>}} -> ok
        after 1000 -> ?assert(false, no_hold) end,
        stop_agent(Pid)
    end).

held_acknowledges_the_current_hold() ->
    with_store(fun() ->
        meck:expect(yuzu_gw_upstream, forward_guardian_message, fun(_, _, _) -> ok end),
        {Pid, AgentId} = start_agent(<<"hold-1">>, self()),
        ok = yuzu_gw_guardian_store:mark_owed(AgentId, #{session => <<"sess-hold-1">>,
                                                          peer => <<"p">>, from => session}, 0),
        Hold = fun() ->
                   Id = yuzu_gw_guardian_signal:new_id(),
                   {ok, _} = yuzu_gw_guardian_store:stamp_hold(yuzu_gw_guardian_store:owed(AgentId),
                                                               Id, 1),
                   ok = yuzu_gw_agent:guardian_signal(AgentId, hold, Id, false, <<"sess-hold-1">>),
                   receive {send_command, #{command_id := Id}} -> Id
                   after 1000 -> ?assert(false, no_hold) end
               end,
        Dropped = fun() ->
                      length([x || {_, {telemetry, execute,
                                        [[yuzu, gw, guardian, signal_reply_dropped], _, _]}, _}
                                       <- meck:history(telemetry)])
                  end,
        Acked = fun() ->
                    length([x || {_, {telemetry, execute,
                                      [[yuzu, gw, guardian, hold_acked], _, _]}, _}
                                     <- meck:history(telemetry)])
                end,
        Id1 = Hold(),
        meck:reset(telemetry),
        Held = fun(Id) -> #{command_id => Id, status => 'SUCCESS', output => <<"held">>} end,
        %% another word on a success, a status that is neither (a timeout), an id that is not
        %% ours, and an id the row does not name: none acknowledges
        Pid ! {stream_data, (Held(Id1))#{output => <<"held now">>}},
        Pid ! {stream_data, (Held(Id1))#{status => 'TIMEOUT'}},
        Pid ! {stream_data, Held(<<"not-ours">>)},
        Pid ! {stream_data, Held(<<"gwg-0000000000000000">>)},
        {ok, _} = yuzu_gw_agent:get_info(Pid),
        %% (the id that is not ours is an orphan the session logs, not a dropped answer)
        ?assertEqual(3, Dropped()),
        ?assertEqual(0, Acked()),
        ?assertMatch(#{hold_acked := false}, yuzu_gw_guardian_store:owed(AgentId)),
        %% the right one, with binary keys as a decoded frame may carry them
        Pid ! {stream_data, #{<<"command_id">> => Id1, <<"status">> => 'SUCCESS',
                              <<"output">> => <<"held">>}},
        {ok, _} = yuzu_gw_agent:get_info(Pid),
        ?assertEqual(1, Acked()),
        ?assertMatch(#{hold_acked := true}, yuzu_gw_guardian_store:owed(AgentId)),
        %% a second answer to the same hold changes nothing and is counted dropped
        Pid ! {stream_data, Held(Id1)},
        {ok, _} = yuzu_gw_agent:get_info(Pid),
        ?assertEqual(1, Acked()),
        ?assertEqual(4, Dropped()),
        ?assertEqual(0, meck:num_calls(yuzu_gw_upstream, forward_guardian_message, '_')),
        stop_agent(Pid)
    end).

%% A round out for agent AgentId, its replay written to the stream and its id returned.
asked_round(AgentId, Session) ->
    ok = yuzu_gw_guardian_store:mark_owed(AgentId, #{session => Session, peer => <<"p">>,
                                                      from => session}, 0),
    Id = yuzu_gw_guardian_signal:new_id(),
    {ok, _} = yuzu_gw_guardian_store:ask(AgentId, Id, erlang:monotonic_time(millisecond)),
    ok = yuzu_gw_agent:guardian_signal(AgentId, replay, Id, false, Session),
    receive {send_command, #{command_id := Id, action := <<"replay">>}} -> Id
    after 1000 -> ?assert(false, no_replay) end.

done_settles_or_returns_the_round() ->
    with_store(fun() ->
        meck:expect(yuzu_gw_upstream, forward_guardian_message, fun(_, _, _) -> ok end),
        {Pid, AgentId} = start_agent(<<"done-1">>, self()),
        Session = <<"sess-done-1">>,
        Done = fun(Id) -> #{command_id => Id, status => 'SUCCESS', output => <<"done">>} end,
        Id1 = asked_round(AgentId, Session),
        meck:reset(telemetry),
        %% a late answer to another round, or one that is not ours: nothing
        Pid ! {stream_data, Done(<<"gwg-0000000000000000">>)},
        {ok, _} = yuzu_gw_agent:get_info(Pid),
        ?assertEqual(asked, owed_state(AgentId)),
        %% the round's own answer, nothing given up meanwhile: settled
        Pid ! {stream_data, Done(Id1)},
        {ok, _} = yuzu_gw_agent:get_info(Pid),
        ?assertMatch(#{state := settled, unanswered := 0}, yuzu_gw_guardian_store:owed(AgentId)),
        receive {send_command, _} -> ?assert(false, hold_after_a_clean_round) after 50 -> ok end,
        Answers = fun() -> [Meta || {_, {telemetry, execute,
                                         [[yuzu, gw, guardian, replay_answered], _, Meta]}, _}
                                        <- meck:history(telemetry)] end,
        ?assertEqual([#{answer => done}], Answers()),
        %% a second `done' for it is dropped, not counted again
        Pid ! {stream_data, Done(Id1)},
        {ok, _} = yuzu_gw_agent:get_info(Pid),
        ?assertEqual([#{answer => done}], Answers()),
        %% a round with a report given up in the middle: unclean, owed again, held at once
        ok = yuzu_gw_guardian_store:mark_owed(AgentId, #{session => Session, peer => <<"p">>,
                                                          from => session}, 10),
        Id2 = yuzu_gw_guardian_signal:new_id(),
        {ok, _} = yuzu_gw_guardian_store:ask(AgentId, Id2, 20),
        ok = yuzu_gw_guardian_store:mark_owed(AgentId, #{session => Session, peer => <<"p">>,
                                                          from => session}, 30),
        Pid ! {stream_data, Done(Id2)},
        #{command_id := HoldId, action := <<"hold">>} =
            receive {send_command, C} -> C after 1000 -> ?assert(false, no_hold) end,
        ?assertMatch(#{state := owed, rounds := 1, hold_id := HoldId, hold_acked := false},
                     yuzu_gw_guardian_store:owed(AgentId)),
        ?assertEqual([#{answer => done}, #{answer => unclean}], Answers()),
        stop_agent(Pid)
    end).

busy_holds_the_ask_back_30_s() ->
    with_store(fun() ->
        meck:expect(yuzu_gw_upstream, forward_guardian_message, fun(_, _, _) -> ok end),
        {Pid, AgentId} = start_agent(<<"busy-1">>, self()),
        Id = asked_round(AgentId, <<"sess-busy-1">>),
        Busy = fun(I) -> #{command_id => I, status => 'SUCCESS', output => <<"busy">>} end,
        Pid ! {stream_data, Busy(<<"gwg-0000000000000000">>)},
        {ok, _} = yuzu_gw_agent:get_info(Pid),
        ?assertEqual(asked, owed_state(AgentId)),
        Before = erlang:monotonic_time(millisecond),
        Pid ! {stream_data, Busy(Id)},
        {ok, _} = yuzu_gw_agent:get_info(Pid),
        After = erlang:monotonic_time(millisecond),
        #{state := owed, not_before_ms := NB, rounds := 0, unanswered := 0} =
            yuzu_gw_guardian_store:owed(AgentId),
        ?assert(NB >= Before + 30000 andalso NB =< After + 30000),
        stop_agent(Pid)
    end).

a_failure_reply_is_no_custody() ->
    with_store(fun() ->
        meck:expect(yuzu_gw_upstream, forward_guardian_message, fun(_, _, _) -> ok end),
        {Pid, AgentId} = start_agent(<<"nocust-1">>, self()),
        Id = asked_round(AgentId, <<"sess-nocust-1">>),
        meck:reset(telemetry),
        %% what an agent build that does not know the action writes
        Pid ! {stream_data, #{command_id => Id, plugin => <<"__guard__">>, status => 'FAILURE',
                              exit_code => 4, output => <<"unknown __guard__ action: replay">>}},
        {ok, _} = yuzu_gw_agent:get_info(Pid),
        ?assertMatch(#{state := no_custody}, yuzu_gw_guardian_store:owed(AgentId)),
        ?assertEqual(1, yuzu_gw_guardian_store:no_custody_count()),
        ?assertEqual(0, yuzu_gw_guardian_store:asked_count()),
        ?assertEqual(1, length([x || {_, {telemetry, execute, [[yuzu, gw, guardian, no_custody], _, _]}, _}
                                         <- meck:history(telemetry)])),
        %% never forwarded upstream, no pending entry; a second failure changes nothing further
        Pid ! {stream_data, #{command_id => Id, status => 'FAILURE', output => <<"x">>}},
        {ok, Info} = yuzu_gw_agent:get_info(Pid),
        ?assertEqual(0, maps:get(pending_cmds, Info)),
        ?assertEqual(0, meck:num_calls(yuzu_gw_upstream, forward_guardian_message, '_')),
        ?assertEqual(1, length([x || {_, {telemetry, execute, [[yuzu, gw, guardian, no_custody], _, _]}, _}
                                         <- meck:history(telemetry)])),
        %% #10803: from here on what the gateway gives up for this agent is lost, not
        %% returned, and nothing is sent (a hold the row did not already carry would be one)
        meck:reset(telemetry),
        Row = yuzu_gw_guardian_store:owed(AgentId),
        ok = yuzu_gw_guardian:give_up(AgentId, ttl, 1, #{session => <<"sess-nocust-1">>,
                                                          from => upstream}),
        ok = yuzu_gw_guardian:give_up(AgentId, queue_full, 1, #{session => <<"sess-nocust-1">>,
                                                                 from => session}),
        Counted = [{Event, maps:get(reason, Meta)}
                   || {_, {telemetry, execute, [[yuzu, gw, guardian, Event], _, Meta]}, _}
                          <- meck:history(telemetry),
                      Event =:= forward_lost orelse Event =:= forward_returned],
        ?assertEqual([{forward_lost, no_custody}, {forward_lost, no_custody_refused}], Counted),
        ?assertEqual(Row, yuzu_gw_guardian_store:owed(AgentId)),
        stop_agent(Pid)
    end).

%% R1 (sec2-1): what a failure reply may do to the row. The two texts are the agent's own
%% (agents/core/src/guardian_engine.cpp: "unknown __guard__ action: " + action; agent.cpp:
%% "guardian engine not initialised"); a FAILURE for a passing fault says anything else
%% ("guardian dispatch threw (firewalled)" is the one the agent writes today).
failure_frame(Id, Text) ->
    #{command_id => Id, plugin => <<"__guard__">>, status => 'FAILURE', exit_code => 1,
      output => Text}.

failure_counts() ->
    Count = fun(Event) -> length([x || {_, {telemetry, execute, [[yuzu, gw, guardian, E], _, _]}, _}
                                           <- meck:history(telemetry), E =:= Event]) end,
    {Count(no_custody), Count(signal_reply_dropped)}.

%% A hold written to the stream for AgentId's row (the row's current hold id), returned.
sent_hold(AgentId, Session) ->
    Id = yuzu_gw_guardian_signal:new_id(),
    {ok, _} = yuzu_gw_guardian_store:stamp_hold(yuzu_gw_guardian_store:owed(AgentId), Id,
                                                erlang:monotonic_time(millisecond)),
    ok = yuzu_gw_agent:guardian_signal(AgentId, hold, Id, false, Session),
    receive {send_command, #{command_id := Id, action := <<"hold">>}} -> Id
    after 1000 -> ?assert(false, no_hold) end.

a_failure_for_the_current_hold_is_no_custody() ->
    with_store(fun() ->
        meck:expect(yuzu_gw_upstream, forward_guardian_message, fun(_, _, _) -> ok end),
        [begin
             {Pid, AgentId} = start_agent(Name, self()),
             Session = <<"sess-", Name/binary>>,
             ok = yuzu_gw_guardian_store:mark_owed(AgentId, #{session => Session, peer => <<"p">>,
                                                               from => session}, 0),
             HoldId = sent_hold(AgentId, Session),
             meck:reset(telemetry),
             Pid ! {stream_data, failure_frame(HoldId, Text)},
             {ok, _} = yuzu_gw_agent:get_info(Pid),
             ?assertMatch(#{state := no_custody}, yuzu_gw_guardian_store:owed(AgentId)),
             ?assertEqual({1, 0}, failure_counts()),
             stop_agent(Pid)
         end || {Name, Text} <- [{<<"nc-h-1">>, <<"unknown __guard__ action: hold">>},
                                 {<<"nc-h-2">>, <<"guardian engine not initialised">>}]]
    end).

%% COD-R01 (adversarial review, round H). A row an owner restart left with no session (adopt_row/3)
%% was left sessionless by the no-copy answer too: it then matched every later session's give-up,
%% which was counted lost{no_custody} for an agent that never answered, and no session's end
%% deleted it. Now the answer binds it to the session that gave it.
a_no_custody_row_ends_with_the_session_that_proved_it() ->
    with_store(fun() ->
        meck:expect(yuzu_gw_upstream, forward_guardian_message, fun(_, _, _) -> ok end),
        {Pid, AgentId} = start_agent(<<"r01-1">>, self()),
        Session = <<"sess-r01-1">>,
        Other = <<"sess-r01-other">>,
        HoldId = yuzu_gw_guardian_signal:new_id(),
        {ok, created, _} = yuzu_gw_guardian_store:mark(AgentId, #{session => undefined, peer => <<"p">>,
                                                                   from => session}, 0, HoldId),
        meck:reset(telemetry),
        Pid ! {stream_data, failure_frame(HoldId, <<"unknown __guard__ action: hold">>)},
        {ok, _} = yuzu_gw_agent:get_info(Pid),
        ?assertMatch(#{state := no_custody, session := Session}, yuzu_gw_guardian_store:owed(AgentId)),
        %% another session's give-up is not read as the proving session's own: the row is left
        %% (the registry names this session, not that one) and the report is returned, not lost
        Row = yuzu_gw_guardian_store:owed(AgentId),
        meck:reset(telemetry),
        ok = yuzu_gw_guardian:give_up(AgentId, ttl, 1, #{session => Other, peer => <<"p">>,
                                                         from => upstream}),
        ?assertEqual(Row, yuzu_gw_guardian_store:owed(AgentId)),
        ?assertEqual([{forward_returned, ttl}], forward_counts()),
        %% the session ends: the row goes with it, owing nothing and counting nothing
        meck:reset(telemetry),
        Pid ! stream_closed,
        ok = wait_for_death(Pid, 2000),
        ?assertEqual(none, owed_state(AgentId)),
        ?assertEqual([], owed_dropped_reasons()),
        %% a later session's give-up owes the agent a replay, as it would for a fresh agent
        ok = yuzu_gw_guardian:give_up(AgentId, ttl, 1, #{session => Other, peer => <<"p">>,
                                                         from => upstream}),
        ?assertEqual([{forward_returned, ttl}], forward_counts()),
        ?assertMatch(#{state := owed, session := Other}, yuzu_gw_guardian_store:owed(AgentId))
    end).

%% COD-R3-01 (adversarial review, round 3). Session S1 proved the agent keeps no copy, so its row is
%% bound to S1 as `no_custody'. While the registry names nobody (an owner handover), S2's entry is
%% given up: adopt_row/3 refuses a no_custody row, so the report was counted returned with nothing
%% owed. Now the row is replaced, by a swap of exactly the row read, by a fresh sessionless `owed'
%% one (a new hold id, no acknowledgement, none of the old evidence), and the session that comes back
%% is sent a hold on entry.
a_silent_registry_keeps_another_sessions_report_owed_over_a_no_custody_row() ->
    with_store(fun() ->
        meck:expect(yuzu_gw_upstream, forward_guardian_message, fun(_, _, _) -> ok end),
        {Pid, AgentId} = start_agent(<<"r3x-1">>, self()),
        S1 = <<"sess-r3x-1">>,
        S2 = <<"sess-r3x-second">>,
        HoldId = yuzu_gw_guardian_signal:new_id(),
        {ok, created, _} = yuzu_gw_guardian_store:mark(AgentId, #{session => S1, peer => <<"p">>,
                                                                 from => session}, 0, HoldId),
        Pid ! {stream_data, failure_frame(HoldId, <<"unknown __guard__ action: hold">>)},
        {ok, _} = yuzu_gw_agent:get_info(Pid),
        ?assertMatch(#{state := no_custody, session := S1}, yuzu_gw_guardian_store:owed(AgentId)),
        ok = yuzu_gw_registry:deregister_agent(AgentId),
        ok = wait_for_registry_gone(AgentId),
        meck:reset(telemetry),
        ok = yuzu_gw_guardian:give_up(AgentId, ttl, 1, #{session => S2, peer => <<"p">>,
                                                         from => upstream}),
        ?assertEqual([{forward_returned, ttl}], forward_counts()),
        #{hold_id := NewHold} = Row = yuzu_gw_guardian_store:owed(AgentId),
        ?assertMatch(#{state := owed, session := undefined, hold_acked := false, gen := 1,
                       ask_id := undefined, unanswered := 0}, Row),
        ?assert(is_binary(NewHold)),
        ?assertNotEqual(HoldId, NewHold),
        %% S1's end finds a row that is not its own and leaves it (the debt is not S1's to end)
        Pid ! stream_closed,
        ok = wait_for_death(Pid, 2000),
        ?assertMatch(#{state := owed, session := undefined}, yuzu_gw_guardian_store:owed(AgentId)),
        ?assertEqual([], owed_dropped_reasons()),
        %% the registry recovers, naming S2: its entry into streaming is sent the hold
        ?assertMatch({send, #{action := <<"hold">>}, _}, yuzu_gw_guardian_signal:hold_on_entry(AgentId, S2)),
        %% a second give-up of S2 only raises the row it owes
        ok = yuzu_gw_guardian:give_up(AgentId, ttl, 1, #{session => S2, peer => <<"p">>,
                                                         from => upstream}),
        ?assertMatch(#{state := owed, session := undefined, gen := 2}, yuzu_gw_guardian_store:owed(AgentId))
    end).

forward_counts() ->
    [{Event, maps:get(reason, Meta)}
     || {_, {telemetry, execute, [[yuzu, gw, guardian, Event], _, Meta]}, _} <- meck:history(telemetry),
        Event =:= forward_lost orelse Event =:= forward_returned].

a_failure_for_a_stale_id_changes_nothing() ->
    with_store(fun() ->
        meck:expect(yuzu_gw_upstream, forward_guardian_message, fun(_, _, _) -> ok end),
        {Pid, AgentId} = start_agent(<<"nc-s-1">>, self()),
        Session = <<"sess-nc-s-1">>,
        ok = yuzu_gw_guardian_store:mark_owed(AgentId, #{session => Session, peer => <<"p">>,
                                                          from => session}, 0),
        Old = sent_hold(AgentId, Session),
        Current = sent_hold(AgentId, Session),
        ?assertNotEqual(Old, Current),
        Row = yuzu_gw_guardian_store:owed(AgentId),
        meck:reset(telemetry),
        %% the answer to the hold the row has since replaced, a gateway id the row never named,
        %% and one that is not a gateway id at all: each says the agent does not know the action
        [Pid ! {stream_data, failure_frame(Id, <<"unknown __guard__ action: hold">>)}
         || Id <- [Old, <<"gwg-0000000000000000">>, <<"not-ours">>]],
        {ok, _} = yuzu_gw_agent:get_info(Pid),
        ?assertEqual(Row, yuzu_gw_guardian_store:owed(AgentId)),
        %% the first two are answers to signals (dropped, counted); the third an orphan
        ?assertEqual({0, 2}, failure_counts()),
        stop_agent(Pid)
    end).

a_transient_failure_for_the_current_id_changes_nothing() ->
    with_store(fun() ->
        meck:expect(yuzu_gw_upstream, forward_guardian_message, fun(_, _, _) -> ok end),
        {Pid, AgentId} = start_agent(<<"nc-t-1">>, self()),
        Id = asked_round(AgentId, <<"sess-nc-t-1">>),
        Row = yuzu_gw_guardian_store:owed(AgentId),
        meck:reset(telemetry),
        [Pid ! {stream_data, failure_frame(Id, Text)}
         || Text <- [<<"guardian dispatch threw (firewalled)">>, <<>>, <<"x">>,
                     %% the right words, but not at the start
                     <<"error: unknown __guard__ action: replay">>,
                     <<"Guardian engine not initialised">>]],
        Pid ! {stream_data, maps:remove(output, failure_frame(Id, <<>>))},
        {ok, _} = yuzu_gw_agent:get_info(Pid),
        ?assertEqual(Row, yuzu_gw_guardian_store:owed(AgentId)),
        ?assertMatch(#{state := asked}, yuzu_gw_guardian_store:owed(AgentId)),
        ?assertEqual({0, 6}, failure_counts()),
        %% and the round is still answerable
        Pid ! {stream_data, #{command_id => Id, status => 'SUCCESS', output => <<"done">>}},
        {ok, _} = yuzu_gw_agent:get_info(Pid),
        ?assertMatch(#{state := settled}, yuzu_gw_guardian_store:owed(AgentId)),
        stop_agent(Pid)
    end).

a_failure_for_another_sessions_row_changes_nothing() ->
    with_store(fun() ->
        meck:expect(yuzu_gw_upstream, forward_guardian_message, fun(_, _, _) -> ok end),
        {Pid, AgentId} = start_agent(<<"nc-o-1">>, self()),
        %% a row of an earlier session of the agent, carrying a hold id; the live session
        %% (sess-nc-o-1) is answered with that id (a superseded session that still streams
        %% answers older signals, or a reply crosses the reconnect)
        HoldId = yuzu_gw_guardian_signal:new_id(),
        {ok, created, _} = yuzu_gw_guardian_store:mark(AgentId, #{session => <<"an-older-session">>,
                                                                   peer => <<"p">>, from => session},
                                                       0, HoldId),
        Row = yuzu_gw_guardian_store:owed(AgentId),
        meck:reset(telemetry),
        Pid ! {stream_data, failure_frame(HoldId, <<"unknown __guard__ action: hold">>)},
        {ok, _} = yuzu_gw_agent:get_info(Pid),
        ?assertEqual(Row, yuzu_gw_guardian_store:owed(AgentId)),
        ?assertEqual({0, 1}, failure_counts()),
        stop_agent(Pid)
    end).

%% R3 (UP2-4 / CH2-1, the chaos probe t6:up24 as a test on the real session process). The agent
%% reconnected as `sess-r3-1'; the upstream process expires its OLD session's entry first (the row
%% is made for that session and its hold is cast to the live session process, which will delete
%% the stale row when it handles it) and, before the process does, the LIVE session's entry. The
%% second give-up used to be returned with no row and no hold, and the stale cast then removed
%% the only row: nothing owed, the live session's report never asked for.
a_give_up_over_a_stale_row_owes_the_live_session() ->
    with_store(fun() ->
        meck:expect(yuzu_gw_upstream, forward_guardian_message, fun(_, _, _) -> ok end),
        {Pid, AgentId} = start_agent(<<"r3-1">>, self()),
        Live = <<"sess-r3-1">>,
        Old = <<"sess-r3-old">>,
        Up = fun(S) -> #{session => S, peer => <<"10.0.0.1">>, from => upstream} end,
        ok = sys:suspend(Pid),
        try
            ok = yuzu_gw_guardian:give_up(AgentId, ttl, 1, Up(Old)),
            ?assertMatch(#{session := Old, state := owed}, yuzu_gw_guardian_store:owed(AgentId)),
            meck:reset(telemetry),
            ok = yuzu_gw_guardian:give_up(AgentId, ttl, 1, Up(Live)),
            %% counted returned, like the first, and the agent is owed under the live session
            ?assertEqual(1, length([x || {_, {telemetry, execute, [[yuzu, gw, guardian, forward_returned], _,
                                                                    #{reason := ttl}]}, _}
                                             <- meck:history(telemetry)])),
            ?assertMatch(#{session := Live, state := owed, gen := 1, hold_acked := false},
                         yuzu_gw_guardian_store:owed(AgentId))
        after
            ok = sys:resume(Pid)
        end,
        %% the process handles the older session's hold (a stale row: nothing to delete now) and
        %% then the live session's own, which is written to the stream with the row's hold id
        {ok, _} = yuzu_gw_agent:get_info(Pid),
        #{hold_id := HoldId} = yuzu_gw_guardian_store:owed(AgentId),
        ?assertMatch(#{session := Live, state := owed}, yuzu_gw_guardian_store:owed(AgentId)),
        receive {send_command, #{command_id := HoldId, action := <<"hold">>}} -> ok
        after 1000 -> ?assert(false, no_hold_for_the_live_session) end,
        stop_agent(Pid)
    end).

%% COD-04 (adversarial review of 47820727de). A refusal at admission (queue_full, agent_full ...) is
%% given up by the agent's own session process, with that session's id, and used to replace any
%% other session's row without asking the registry on the ground that "the session that is refusing
%% is the live one". A session that a newer one has superseded still streams for a while (the
%% down channel is not closed until its stream ends) and still admits reports, so its refusal
%% replaced the LIVE session's row, which the live session's own signal then deleted as the older
%% session's: the manual said the row of a live session is left, and the report was owed nothing.
%% A different session's row is now decided by the registry for a session-origin give-up exactly as
%% for an upstream one (yuzu_gw_guardian:owe_other_session/5): the row is replaced when the registry
%% names the refusing session, left when it names another live session, and taken for no session
%% (kept owed) when it names none.
a_superseded_sessions_refusal_leaves_the_live_row() ->
    with_store(fun() ->
        meck:expect(yuzu_gw_upstream, forward_guardian_message, fun(_, _, _) -> ok end),
        {Pid, AgentId} = start_agent(<<"c04-1">>, self()),
        Live = <<"sess-c04-1">>,
        Old = <<"sess-c04-old">>,
        ok = yuzu_gw_guardian:give_up(AgentId, ttl, 1,
                                      #{session => Live, peer => <<"10.0.0.1">>, from => upstream}),
        receive {send_command, #{action := <<"hold">>}} -> ok after 1000 -> ?assert(false, no_hold) end,
        Row = yuzu_gw_guardian_store:owed(AgentId),
        ?assertMatch(#{session := Live, state := owed}, Row),
        meck:reset(telemetry),
        ok = yuzu_gw_guardian:give_up(AgentId, agent_full, 1,
                                      #{session => Old, peer => <<"10.0.0.2">>, from => session}),
        {ok, _} = yuzu_gw_agent:get_info(Pid),
        %% the live row stands, as it was, and the refusal is counted all the same
        ?assertEqual(Row, yuzu_gw_guardian_store:owed(AgentId)),
        ?assertEqual(1, length([x || {_, {telemetry, execute, [[yuzu, gw, guardian, forward_returned], _,
                                                                #{reason := agent_full}]}, _}
                                         <- meck:history(telemetry)])),
        ?assertEqual([], [x || {_, {telemetry, execute, [[yuzu, gw, guardian, owed_dropped], _, _]}, _}
                                   <- meck:history(telemetry)]),
        receive {send_command, _} -> ?assert(false, a_hold_for_the_superseded_session) after 50 -> ok end,
        stop_agent(Pid),
        ok = wait_for_registry_gone(AgentId)
    end).

a_refusal_while_the_registry_is_silent_adopts_the_row() ->
    with_store(fun() ->
        meck:expect(yuzu_gw_upstream, forward_guardian_message, fun(_, _, _) -> ok end),
        {Pid, AgentId} = start_agent(<<"c04-2">>, self()),
        S1 = <<"sess-c04-first">>,
        S2 = <<"sess-c04-second">>,
        ok = yuzu_gw_registry:deregister_agent(AgentId),
        ok = wait_for_registry_gone(AgentId),
        {ok, created, _} = yuzu_gw_guardian_store:mark(AgentId, #{session => S1, peer => <<"10.0.0.1">>,
                                                                  from => upstream}, 0, undefined),
        ok = yuzu_gw_guardian:give_up(AgentId, queue_full, 1,
                                      #{session => S2, peer => <<"10.0.0.2">>, from => session}),
        %% neither session can be called the older one: the row is kept for whichever comes back
        ?assertMatch(#{session := undefined, state := owed, gen := 2, hold_acked := false},
                     yuzu_gw_guardian_store:owed(AgentId)),
        stop_agent(Pid)
    end).

the_live_sessions_refusal_replaces_an_older_row() ->
    with_store(fun() ->
        meck:expect(yuzu_gw_upstream, forward_guardian_message, fun(_, _, _) -> ok end),
        {Pid, AgentId} = start_agent(<<"c04-3">>, self()),
        Live = <<"sess-c04-3">>,
        Old = <<"sess-c04-older">>,
        {ok, created, _} = yuzu_gw_guardian_store:mark(AgentId, #{session => Old, peer => <<"10.0.0.1">>,
                                                                  from => upstream}, 0, undefined),
        ok = yuzu_gw_guardian:give_up(AgentId, queue_full, 1,
                                      #{session => Live, peer => <<"10.0.0.2">>, from => session}),
        ?assertMatch(#{session := Live, state := owed, gen := 1}, yuzu_gw_guardian_store:owed(AgentId)),
        #{hold_id := HoldId} = yuzu_gw_guardian_store:owed(AgentId),
        receive {send_command, #{command_id := HoldId, action := <<"hold">>}} -> ok
        after 1000 -> ?assert(false, no_hold_for_the_live_session) end,
        stop_agent(Pid)
    end).

%% COD-05 (adversarial review of 47820727de). yuzu_gw_guardian:owe/4 marks the row and then casts the
%% first hold as a second step, from the process that gave the entry up; the upstream tick can ask
%% for the replay in between, from another process, and the session then wrote the replay before the
%% hold ("the first hold always precedes the first replay", #10803). The session now writes
%% a signal only while its row still names it, and writes the row's own hold before a replay.
a_late_first_hold_is_fenced_and_the_hold_still_precedes_the_replay() ->
    with_store(fun() ->
        {Pid, AgentId} = start_agent(<<"c05-1">>, self()),
        HoldId = yuzu_gw_guardian_signal:new_id(),
        AskId = yuzu_gw_guardian_signal:new_id(),
        %% the row as the tick left it: asked, with the hold the marker minted still on it
        ok = want_signal(AgentId, replay, AskId, HoldId),
        meck:reset(telemetry),
        %% the tick's replay is handled first, then the marker's delayed first hold
        ok = yuzu_gw_agent:guardian_signal(AgentId, replay, AskId, false, undefined),
        ok = yuzu_gw_agent:guardian_signal(AgentId, hold, HoldId, false, undefined),
        {ok, _} = yuzu_gw_agent:get_info(Pid),
        ?assertMatch(#{command_id := HoldId, action := <<"hold">>},
                     receive {send_command, C1} -> C1 after 1000 -> ?assert(false, no_hold) end),
        ?assertMatch(#{command_id := AskId, action := <<"replay">>},
                     receive {send_command, C2} -> C2 after 1000 -> ?assert(false, no_replay) end),
        receive {send_command, C3} -> ?assert(false, {a_third_command, C3}) after 50 -> ok end,
        ?assertEqual([hold, replay], signals_sent()),
        ?assertEqual([stale], not_sent_reasons()),
        stop_agent(Pid)
    end).

a_replay_asked_between_rebind_and_stream_entry_writes_a_hold_first() ->
    with_store(fun() ->
        AgentId = <<"rebind-ask-1">>,
        _A = start_session(AgentId, <<"sess-A">>, self()),
        ok = mark_row_for(AgentId, <<"sess-A">>),
        B = start_session(AgentId, <<"sess-B">>, undefined),
        %% the tick asks the rebound row before B enters streaming, so entry sends no hold
        AskId = yuzu_gw_guardian_signal:new_id(),
        {ok, #{hold_id := HoldId}} =
            yuzu_gw_guardian_store:ask(AgentId, AskId, erlang:monotonic_time(millisecond)),
        gen_statem:cast(B, {stream_ready, self()}),
        ok = yuzu_gw_agent:guardian_signal(AgentId, replay, AskId, false, <<"sess-B">>),
        {ok, #{state := streaming}} = yuzu_gw_agent:get_info(B),
        ?assertMatch(#{command_id := HoldId, action := <<"hold">>},
                     receive {send_command, C1} -> C1 after 1000 -> ?assert(false, no_hold) end),
        ?assertMatch(#{command_id := AskId, action := <<"replay">>},
                     receive {send_command, C2} -> C2 after 1000 -> ?assert(false, no_replay) end)
    end).

a_signal_the_row_no_longer_wants_is_dropped_and_counted() ->
    with_store(fun() ->
        {Pid, AgentId} = start_agent(<<"c05-2">>, self()),
        Old = yuzu_gw_guardian_signal:new_id(),
        Cur = yuzu_gw_guardian_signal:new_id(),
        Ask = yuzu_gw_guardian_signal:new_id(),
        Quiet = fun() -> {ok, _} = yuzu_gw_agent:get_info(Pid),
                         receive {send_command, C} -> ?assert(false, {written, C}) after 30 -> ok end end,
        %% no row at all
        meck:reset(telemetry),
        ok = yuzu_gw_agent:guardian_signal(AgentId, hold, Old, false, undefined),
        Quiet(),
        %% a hold the row has replaced (the tick renewed it)
        ok = want_signal(AgentId, hold, Cur, Cur),
        ok = yuzu_gw_agent:guardian_signal(AgentId, hold, Old, false, undefined),
        Quiet(),
        %% a replay the row never asked
        ok = yuzu_gw_agent:guardian_signal(AgentId, replay, Ask, false, undefined),
        Quiet(),
        %% a hold after the round it belonged to settled (the row is no longer owed)
        ok = want_signal(AgentId, replay, Ask, Cur),
        {ok, _} = yuzu_gw_guardian_store:done(AgentId, Ask, 1, yuzu_gw_guardian_signal:new_id()),
        ?assertMatch(#{state := settled}, yuzu_gw_guardian_store:owed(AgentId)),
        ok = yuzu_gw_agent:guardian_signal(AgentId, hold, Cur, false, undefined),
        Quiet(),
        ?assertEqual([stale, stale, stale, stale], not_sent_reasons()),
        ?assertEqual([], signals_sent()),
        %% a hold the session already wrote is not written again
        ok = want_signal(AgentId, hold, Cur, Cur),
        ok = yuzu_gw_agent:guardian_signal(AgentId, hold, Cur, false, undefined),
        receive {send_command, #{command_id := Cur}} -> ok after 1000 -> ?assert(false, no_hold) end,
        ok = yuzu_gw_agent:guardian_signal(AgentId, hold, Cur, false, undefined),
        Quiet(),
        ?assertEqual([hold], signals_sent()),
        ?assertEqual([stale, stale, stale, stale, stale], not_sent_reasons()),
        stop_agent(Pid)
    end).

the_hold_of_an_unclean_done_is_not_written_twice() ->
    with_store(fun() ->
        meck:expect(yuzu_gw_upstream, forward_guardian_message, fun(_, _, _) -> ok end),
        {Pid, AgentId} = start_agent(<<"c05-3">>, self()),
        Hold1 = yuzu_gw_guardian_signal:new_id(),
        Ask = yuzu_gw_guardian_signal:new_id(),
        ok = want_signal(AgentId, replay, Ask, Hold1),
        ok = yuzu_gw_agent:guardian_signal(AgentId, replay, Ask, false, undefined),
        receive {send_command, #{action := <<"hold">>}} -> ok after 1000 -> ?assert(false, no_hold) end,
        receive {send_command, #{command_id := Ask}} -> ok after 1000 -> ?assert(false, no_replay) end,
        %% a report is given up again while the round is out, then the agent answers `done'
        {ok, raised, _} = yuzu_gw_guardian_store:mark(AgentId, #{}, 5, undefined),
        meck:reset(telemetry),
        Pid ! {stream_data, #{command_id => Ask, plugin => <<"__guard__">>, status => 'SUCCESS',
                              output => <<"done">>}},
        {ok, _} = yuzu_gw_agent:get_info(Pid),
        #{state := owed, hold_id := Hold2} = yuzu_gw_guardian_store:owed(AgentId),
        receive {send_command, #{command_id := Hold2, action := <<"hold">>}} -> ok
        after 1000 -> ?assert(false, no_hold_after_unclean_done) end,
        %% the cast of that same hold, however late, adds nothing
        ok = yuzu_gw_agent:guardian_signal(AgentId, hold, Hold2, false, undefined),
        {ok, _} = yuzu_gw_agent:get_info(Pid),
        receive {send_command, C} -> ?assert(false, {written_twice, C}) after 50 -> ok end,
        ?assertEqual([stale], not_sent_reasons()),
        stop_agent(Pid)
    end).

signals_sent() ->
    [S || {_, {telemetry, execute, [[yuzu, gw, guardian, signal_sent], _, #{signal := S}]}, _}
              <- meck:history(telemetry)].

not_sent_reasons() ->
    [R || {_, {telemetry, execute, [[yuzu, gw, guardian, signal_not_sent], _, #{reason := R}]}, _}
              <- meck:history(telemetry)].

a_give_up_of_an_older_entry_leaves_the_live_row() ->
    with_store(fun() ->
        meck:expect(yuzu_gw_upstream, forward_guardian_message, fun(_, _, _) -> ok end),
        {Pid, AgentId} = start_agent(<<"r3-2">>, self()),
        Live = <<"sess-r3-2">>,
        Up = fun(S) -> #{session => S, peer => <<"10.0.0.1">>, from => upstream} end,
        ok = yuzu_gw_guardian:give_up(AgentId, ttl, 1, Up(Live)),
        receive {send_command, #{action := <<"hold">>}} -> ok after 1000 -> ?assert(false, no_hold) end,
        Row = yuzu_gw_guardian_store:owed(AgentId),
        %% an entry of an older session, given up after the live session's row exists: the
        %% live session's replay sends it, so nothing changes and no hold goes
        ok = yuzu_gw_guardian:give_up(AgentId, ttl, 1, Up(<<"sess-r3-old">>)),
        %% one that belongs to a session that is neither the row's nor the live one
        ok = yuzu_gw_guardian:give_up(AgentId, ttl, 1, Up(<<"sess-r3-other">>)),
        {ok, _} = yuzu_gw_agent:get_info(Pid),
        ?assertEqual(Row, yuzu_gw_guardian_store:owed(AgentId)),
        receive {send_command, _} -> ?assert(false, a_hold_for_an_older_entry) after 50 -> ok end,
        %% and with a DIFFERENT live session, a give-up of an entry that is neither the row's nor
        %% the live one's leaves the row as it is (a session that is not reachable)
        ?assertEqual(Row, yuzu_gw_guardian_store:owed(AgentId)),
        stop_agent(Pid),
        ok = wait_for_registry_gone(AgentId)
    end).

%% R3, the compare-and-swap (sec3-2 / G8-4 B). The agent's live session is `sess-r3-5' (the NEWER
%% session) and an older session's row is on the table. A give-up of the entry of a session in
%% between (`sess-r3-mid') reads the registry, which still names that session (the read is from before
%% the newer one registered); while it does, the newer session registers and its own refusal writes
%% its row (the lookup below does that, once). The rebind used to replace whatever row was there by
%% then, so the newer session's row became the older one's and was deleted by the newer session's own
%% first hold: its report owed nothing. Now the rebind swaps only the row it read, finds it changed,
%% reads again and finds the newer session live.
the_rebind_never_overwrites_a_row_written_after_it_was_read() ->
    with_store(fun() ->
        meck:expect(yuzu_gw_upstream, forward_guardian_message, fun(_, _, _) -> ok end),
        {Pid, AgentId} = start_agent(<<"r3-5">>, self()),
        SNew = <<"sess-r3-5">>,
        SMid = <<"sess-r3-mid">>,
        SOld = <<"sess-r3-old">>,
        Up = fun(S) -> #{session => S, peer => <<"10.0.0.1">>, from => upstream} end,
        {ok, created, _} = yuzu_gw_guardian_store:mark(AgentId, Up(SOld), 0, undefined),
        Test = self(),
        Calls = atomics:new(1, []),
        meck:new(yuzu_gw_registry, [passthrough, no_link]),
        try
            meck:expect(yuzu_gw_registry, lookup_local_session,
                        fun(A) when A =:= AgentId, self() =:= Test ->
                                case atomics:add_get(Calls, 1, 1) of
                                    1 ->
                                        ok = yuzu_gw_guardian:give_up(
                                               AgentId, queue_full, 1,
                                               #{session => SNew, peer => <<"10.0.0.2">>, from => session}),
                                        {ok, {Pid, SMid}};
                                    _ ->
                                        meck:passthrough([A])
                                end;
                           (A) ->
                                meck:passthrough([A])
                        end),
            ok = yuzu_gw_guardian:give_up(AgentId, ttl, 1, Up(SMid)),
            {ok, _} = yuzu_gw_agent:get_info(Pid),
            %% the newer session's row stands, its own; nothing made it the older one's
            ?assertMatch(#{session := SNew, state := owed, gen := 1, peer := <<"10.0.0.2">>},
                         yuzu_gw_guardian_store:owed(AgentId)),
            ?assertEqual(1, yuzu_gw_guardian_store:owed_count()),
            %% and its hold, the one that row names, is the only one written (the live session keeps it)
            #{hold_id := HoldId} = yuzu_gw_guardian_store:owed(AgentId),
            receive {send_command, #{command_id := HoldId, action := <<"hold">>}} -> ok
            after 1000 -> ?assert(false, no_hold_for_the_newer_session) end,
            receive {send_command, _} -> ?assert(false, a_second_hold) after 50 -> ok end
        after
            catch meck:unload(yuzu_gw_registry),
            stop_agent(Pid)
        end
    end).

%% R3, the other way the compare-and-swap can lose: the row it read is still the OLDER session's but
%% has changed (that session's own other entry was given up meanwhile and raised it). Leaving it would
%% leave the live session's report owed nothing (the older session's stale clause deletes the row), so
%% the decision is taken again from what is there now.
a_row_changed_while_the_rebind_reads_is_read_again() ->
    with_store(fun() ->
        meck:expect(yuzu_gw_upstream, forward_guardian_message, fun(_, _, _) -> ok end),
        {Pid, AgentId} = start_agent(<<"r3-7">>, self()),
        SLive = <<"sess-r3-7">>,
        SOld = <<"sess-r3-old">>,
        Up = fun(S) -> #{session => S, peer => <<"10.0.0.1">>, from => upstream} end,
        {ok, created, _} = yuzu_gw_guardian_store:mark(AgentId, Up(SOld), 0, undefined),
        Test = self(),
        Calls = atomics:new(1, []),
        meck:new(yuzu_gw_registry, [passthrough, no_link]),
        try
            meck:expect(yuzu_gw_registry, lookup_local_session,
                        fun(A) when A =:= AgentId, self() =:= Test ->
                                case atomics:add_get(Calls, 1, 1) of
                                    1 -> {ok, raised, _} = yuzu_gw_guardian_store:mark(
                                                             AgentId, Up(SOld), 5, undefined),
                                         meck:passthrough([A]);
                                    _ -> meck:passthrough([A])
                                end;
                           (A) ->
                                meck:passthrough([A])
                        end),
            ok = yuzu_gw_guardian:give_up(AgentId, ttl, 1, Up(SLive)),
            {ok, _} = yuzu_gw_agent:get_info(Pid),
            ?assertMatch(#{session := SLive, state := owed, gen := 1}, yuzu_gw_guardian_store:owed(AgentId)),
            #{hold_id := HoldId} = yuzu_gw_guardian_store:owed(AgentId),
            receive {send_command, #{command_id := HoldId, action := <<"hold">>}} -> ok
            after 1000 -> ?assert(false, no_hold_for_the_live_session) end
        after
            catch meck:unload(yuzu_gw_registry),
            stop_agent(Pid)
        end
    end).

%% R3 (qe8-2, the retry bound): a row that changes under every read (the older session raises it each
%% time the registry is asked) is read again only ?OWE_TRIES (3) times and is then left as it is: the
%% give-up neither loops nor writes over a row it did not read. Exactly three registry reads.
a_row_that_changes_under_every_read_is_read_three_times_then_left() ->
    with_store(fun() ->
        meck:expect(yuzu_gw_upstream, forward_guardian_message, fun(_, _, _) -> ok end),
        {Pid, AgentId} = start_agent(<<"r3-8">>, self()),
        SLive = <<"sess-r3-8">>,
        SOld = <<"sess-r3-8-old">>,
        Up = fun(S) -> #{session => S, peer => <<"10.0.0.1">>, from => upstream} end,
        {ok, created, _} = yuzu_gw_guardian_store:mark(AgentId, Up(SOld), 0, undefined),
        Test = self(),
        Calls = atomics:new(1, []),
        meck:new(yuzu_gw_registry, [passthrough, no_link]),
        try
            meck:expect(yuzu_gw_registry, lookup_local_session,
                        fun(A) when A =:= AgentId, self() =:= Test ->
                                N = atomics:add_get(Calls, 1, 1),
                                {ok, raised, _} = yuzu_gw_guardian_store:mark(AgentId, Up(SOld), 5 + N,
                                                                              undefined),
                                meck:passthrough([A]);
                           (A) ->
                                meck:passthrough([A])
                        end),
            ok = yuzu_gw_guardian:give_up(AgentId, ttl, 1, Up(SLive)),
            ?assertEqual(3, atomics:get(Calls, 1)),
            %% left as the older session's row, raised once by each of the three reads
            ?assertMatch(#{session := SOld, state := owed, gen := 4}, yuzu_gw_guardian_store:owed(AgentId))
        after
            catch meck:unload(yuzu_gw_registry),
            stop_agent(Pid)
        end
    end).

%% R3 (G8-4 A, the UP-15 case): the registry has no session for the agent at the moment of the
%% give-up (its owner is mid-restart: the process and its stream are alive, the registry row is gone).
%% An older session's row is on the table. The rebind used to leave it on a registry read that said
%% nothing, and the older session's stale clause then deleted it when the owner came back: nothing
%% owed for good. A silent registry cannot say which session is older, so the row is kept owed for
%% whichever returns (it takes no session, one report more is counted on it), and the owner that
%% comes back holds it.
a_give_up_while_the_owner_restarts_keeps_the_row_owed() ->
    with_store(fun() ->
        meck:expect(yuzu_gw_upstream, forward_guardian_message, fun(_, _, _) -> ok end),
        {Pid, AgentId} = start_agent(<<"r3-6">>, self()),
        S2 = <<"sess-r3-6">>,
        S1 = <<"sess-r3-old">>,
        Up = fun(S) -> #{session => S, peer => <<"10.0.0.1">>, from => upstream} end,
        ok = yuzu_gw_registry:deregister_agent(AgentId),
        ok = wait_for_registry_gone(AgentId),
        {ok, created, _} = yuzu_gw_guardian_store:mark(AgentId, Up(S1), 0, undefined),
        ok = yuzu_gw_guardian:give_up(AgentId, ttl, 1, Up(S2)),
        ?assertMatch(#{session := undefined, state := owed, gen := 2}, yuzu_gw_guardian_store:owed(AgentId)),
        %% the owner is back (the registry names the session again), and the older session's late
        %% hold cast is handled by it: the row is no session's now, so nothing is deleted
        ok = yuzu_gw_registry:register_agent(AgentId, Pid, S2, [], <<>>),
        ok = yuzu_gw_agent:guardian_signal(AgentId, hold, yuzu_gw_guardian_signal:new_id(), false, S1),
        {ok, _} = yuzu_gw_agent:get_info(Pid),
        ?assertMatch(#{session := undefined, state := owed}, yuzu_gw_guardian_store:owed(AgentId)),
        %% and the session that came back holds it: its hold goes to the stream
        HoldId = yuzu_gw_guardian_signal:new_id(),
        {ok, _} = yuzu_gw_guardian_store:stamp_hold(yuzu_gw_guardian_store:owed(AgentId), HoldId, 1),
        ok = yuzu_gw_agent:guardian_signal(AgentId, hold, HoldId, false, undefined),
        receive {send_command, #{command_id := HoldId, action := <<"hold">>}} -> ok
        after 1000 -> ?assert(false, no_hold_for_the_returned_owner) end,
        stop_agent(Pid)
    end).

%% The mirror of the test above, which the registry's silence cannot tell apart from it: the row is
%% the LIVE session's (made by its own give-up) and the entry given up is an OLDER session's (its TTL
%% ran out now), while the registry names nobody (the owner is mid-restart) or is itself down. The
%% row must not become the older session's: the owner that comes back under the live session would
%% delete it as stale with nothing owed. In silence the row is therefore taken by NO session (it
%% matches any), kept owed, and the returning owner holds it. (Against the first form of the fix,
%% which took the row for the entry's session in silence, this is the test that failed: the live
%% session's row came out as the older session's.)
a_silent_registry_does_not_let_an_older_entry_take_the_live_row() ->
    with_store(fun() ->
        meck:expect(yuzu_gw_upstream, forward_guardian_message, fun(_, _, _) -> ok end),
        {Pid, AgentId} = start_agent(<<"r3-8">>, self()),
        SLive = <<"sess-r3-8">>,
        SOld = <<"sess-r3-old">>,
        Up = fun(S) -> #{session => S, peer => <<"10.0.0.1">>, from => upstream} end,
        [begin
             {ok, created, _} = yuzu_gw_guardian_store:mark(AgentId, Up(SLive), 0, undefined),
             Silent(),
             ok = yuzu_gw_guardian:give_up(AgentId, ttl, 1, Up(SOld)),
             %% still owed, and no session's to delete: the live owner's signal finds it
             ?assertMatch(#{session := undefined, state := owed}, yuzu_gw_guardian_store:owed(AgentId)),
             %% the registry answers again, and the live session's own hold (cast before the
             %% silence, for the row as it was) is handled by the live owner: nothing deleted, a hold written
             Back(),
             HoldId = yuzu_gw_guardian_signal:new_id(),
             {ok, _} = yuzu_gw_guardian_store:stamp_hold(yuzu_gw_guardian_store:owed(AgentId), HoldId, 1),
             ok = yuzu_gw_agent:guardian_signal(AgentId, hold, HoldId, false, SLive),
             receive {send_command, #{command_id := HoldId, action := <<"hold">>}} -> ok
             after 1000 -> ?assert(false, no_hold_for_the_live_session) end,
             ?assertMatch(#{state := owed}, yuzu_gw_guardian_store:owed(AgentId)),
             true = yuzu_gw_guardian_store:delete_owed(yuzu_gw_guardian_store:owed(AgentId))
         end || {Silent, Back} <- [{fun() -> ok = yuzu_gw_registry:deregister_agent(AgentId),
                                            ok = wait_for_registry_gone(AgentId) end,
                                    fun() -> ok = yuzu_gw_registry:register_agent(AgentId, Pid, SLive, [], <<>>) end},
                                   {fun() -> meck:new(yuzu_gw_registry, [passthrough, no_link]),
                                            meck:expect(yuzu_gw_registry, lookup_local_session,
                                                        fun(_) -> {error, unavailable} end) end,
                                    fun() -> meck:unload(yuzu_gw_registry) end}]],
        stop_agent(Pid)
    end).

%% Make the row of AgentId one that wants signal Signal with id Id (COD-05: a session writes a
%% signal only while its row still names it). A replay's row carries HoldId as its hold.
want_signal(AgentId, Signal, Id, HoldId) ->
    case yuzu_gw_guardian_store:owed(AgentId) of
        none -> ok;
        Row  -> true = yuzu_gw_guardian_store:delete_owed(Row), ok
    end,
    Now = erlang:monotonic_time(millisecond),
    {ok, created, _} = yuzu_gw_guardian_store:mark(AgentId, #{}, Now, HoldId),
    case Signal of
        hold   -> ok;
        replay -> {ok, _} = yuzu_gw_guardian_store:ask(AgentId, Id, Now), ok
    end.

wait_for_registry_gone(AgentId) ->
    wait_for_registry_gone(AgentId, 400).

wait_for_registry_gone(AgentId, 0) ->
    erlang:error({still_registered, AgentId});
wait_for_registry_gone(AgentId, N) ->
    case yuzu_gw_registry:lookup_local_session(AgentId) of
        error -> ok;
        _     -> timer:sleep(5), wait_for_registry_gone(AgentId, N - 1)
    end.

a_replay_to_a_session_not_streaming_is_released() ->
    with_store(fun() ->
        {Pid, AgentId} = start_agent(<<"notstream-1">>, undefined),
        Session = <<"sess-notstream-1">>,
        ok = yuzu_gw_guardian_store:mark_owed(AgentId, #{session => Session, peer => <<"p">>,
                                                          from => session}, 0),
        Id = yuzu_gw_guardian_signal:new_id(),
        {ok, _} = yuzu_gw_guardian_store:ask(AgentId, Id, 1),
        Before = erlang:monotonic_time(millisecond),
        ok = yuzu_gw_agent:guardian_signal(AgentId, replay, Id, false, Session),
        {ok, #{state := connecting}} = yuzu_gw_agent:get_info(Pid),
        #{state := owed, not_before_ms := NB, ask_id := undefined} =
            yuzu_gw_guardian_store:owed(AgentId),
        ?assert(NB >= Before + 5000),
        ?assertEqual(0, yuzu_gw_guardian_store:asked_count()),
        stop_agent(Pid)
    end).

streaming_entry_sends_the_unacknowledged_hold() ->
    with_store(fun() ->
        {Pid, _} = start_agent(<<"hold-2">>, undefined),
        %% no row: nothing is sent
        gen_statem:cast(Pid, {stream_ready, self()}),
        {ok, #{state := streaming}} = yuzu_gw_agent:get_info(Pid),
        receive {send_command, _} -> ?assert(false, sent_with_no_row) after 50 -> ok end,
        stop_agent(Pid),
        %% an unacknowledged row of this session: a hold, with a new id the row names
        {Pid2, AgentId2} = start_agent(<<"hold-3">>, undefined),
        ok = yuzu_gw_guardian_store:mark_owed(AgentId2, #{session => <<"sess-hold-3">>,
                                                           peer => <<"p">>, from => session}, 0),
        meck:reset(telemetry),
        gen_statem:cast(Pid2, {stream_ready, self()}),
        #{command_id := Id, action := <<"hold">>} =
            receive {send_command, C} -> C after 1000 -> ?assert(false, no_hold) end,
        ?assertMatch(#{hold_id := Id, hold_acked := false}, yuzu_gw_guardian_store:owed(AgentId2)),
        {ok, _} = yuzu_gw_agent:get_info(Pid2),
        ?assertEqual([#{signal => hold, resent => false}],
                     [Meta || {_, {telemetry, execute, [[yuzu, gw, guardian, signal_sent], _, Meta]}, _}
                                  <- meck:history(telemetry)]),
        stop_agent(Pid2),
        %% an acknowledged row: nothing
        {Pid3, AgentId3} = start_agent(<<"hold-4">>, undefined),
        ok = yuzu_gw_guardian_store:mark_owed(AgentId3, #{session => <<"sess-hold-4">>,
                                                           peer => <<"p">>, from => session}, 0),
        {ok, _} = yuzu_gw_guardian_store:stamp_hold(yuzu_gw_guardian_store:owed(AgentId3),
                                                    <<"gwg-1111111111111111">>, 1),
        {ok, _} = yuzu_gw_guardian_store:ack_hold(AgentId3, <<"gwg-1111111111111111">>),
        gen_statem:cast(Pid3, {stream_ready, self()}),
        {ok, #{state := streaming}} = yuzu_gw_agent:get_info(Pid3),
        receive {send_command, _} -> ?assert(false, sent_to_an_acknowledged_row) after 50 -> ok end,
        stop_agent(Pid3)
    end).

entering_streaming_takes_a_row_of_an_older_session() ->
    with_store(fun() ->
        {Pid, AgentId} = start_agent(<<"own-9">>, undefined),
        ok = yuzu_gw_guardian_store:mark_owed(AgentId, #{session => <<"an-older-session">>,
                                                          peer => <<"p">>, from => upstream}, 0),
        %% still connecting: the row is as it was
        {ok, #{state := connecting}} = yuzu_gw_agent:get_info(Pid),
        ?assertMatch(#{session := <<"an-older-session">>}, yuzu_gw_guardian_store:owed(AgentId)),
        gen_statem:cast(Pid, {stream_ready, self()}),
        {ok, #{state := streaming}} = yuzu_gw_agent:get_info(Pid),
        ?assertMatch(#{session := <<"sess-own-9">>, state := owed}, yuzu_gw_guardian_store:owed(AgentId)),
        receive {send_command, #{action := <<"hold">>}} -> ok
        after 1000 -> ?assert(false, no_hold) end,
        stop_agent(Pid)
    end).

%% A session of the agent with an explicit session id (start_agent/2 gives every session of an agent
%% the same one, which cannot tell two sessions apart).
start_session(AgentId, SessionId, StreamPid) ->
    Args = #{agent_id   => AgentId,
             session_id => SessionId,
             stream_pid => StreamPid,
             agent_info => #{plugins => [#{name => <<"svc">>}]},
             peer_addr  => <<"127.0.0.1">>},
    {ok, Pid} = yuzu_gw_agent:start_link(Args),
    unlink(Pid),
    %% The same barrier as start_agent/2: the session has run its state-enter before the test
    %% marks a row.
    {ok, _} = yuzu_gw_agent:get_info(Pid),
    Pid.

mark_row_for(AgentId, SessionId) ->
    ok = yuzu_gw_guardian_store:mark_owed(AgentId, #{session => SessionId, peer => <<"p">>,
                                                      from => session}, 0).

%% Both orders. A session A that a newer session B superseded while A was still connecting
%% reaches streaming with B's row on the table: the row is B's debt, A is not the session the
%% registry names, and deleting it would owe the agent nothing (design doc section 24: never
%% delete on inference). A session that IS the one the registry names takes over an older session's row.
entering_streaming_takes_a_row_only_while_the_registry_names_the_session() ->
    with_store(fun() ->
        AgentId = <<"f3-stream-1">>,
        %% A is superseded by B before its stream is ready
        A = start_session(AgentId, <<"sess-A">>, undefined),
        B = start_session(AgentId, <<"sess-B">>, self()),
        mark_row_for(AgentId, <<"sess-B">>),
        meck:reset(telemetry),
        gen_statem:cast(A, {stream_ready, self()}),
        {ok, #{state := streaming}} = yuzu_gw_agent:get_info(A),
        ?assertMatch(#{session := <<"sess-B">>, state := owed}, yuzu_gw_guardian_store:owed(AgentId)),
        ?assertEqual([], owed_dropped_reasons()),
        stop_agent(A), stop_agent(B),
        %% the other order: C is the session the registry names and the row is an older one's
        _ = yuzu_gw_guardian_store:delete_owed(yuzu_gw_guardian_store:owed(AgentId)),
        C = start_session(AgentId, <<"sess-C">>, undefined),
        mark_row_for(AgentId, <<"sess-old">>),
        meck:reset(telemetry),
        gen_statem:cast(C, {stream_ready, self()}),
        {ok, #{state := streaming}} = yuzu_gw_agent:get_info(C),
        ?assertMatch(#{session := <<"sess-C">>, state := owed}, yuzu_gw_guardian_store:owed(AgentId)),
        ?assertEqual([], owed_dropped_reasons()),
        stop_agent(C),
        _ = yuzu_gw_guardian_store:delete_owed(yuzu_gw_guardian_store:owed(AgentId)),
        %% and when the registry names nobody (the session was deregistered before it reached
        %% streaming) nothing is known about whose the row is: it stays, never deleted on inference
        D = start_session(AgentId, <<"sess-D">>, undefined),
        mark_row_for(AgentId, <<"sess-old">>),
        yuzu_gw_registry:deregister_agent(AgentId, D, <<"sess-D">>),
        _ = sys:get_state(yuzu_gw_registry),
        ?assertEqual(error, yuzu_gw_registry:lookup_local_session(AgentId)),
        meck:reset(telemetry),
        gen_statem:cast(D, {stream_ready, self()}),
        {ok, #{state := streaming}} = yuzu_gw_agent:get_info(D),
        ?assertMatch(#{session := <<"sess-old">>}, yuzu_gw_guardian_store:owed(AgentId)),
        ?assertEqual([], owed_dropped_reasons()),
        stop_agent(D)
    end).

%% The same at registration, where the race is between the registry call that names the session
%% and the deletion that follows it: a newer session registers (and marks its own row) in between.
%% The registry call of A is held after it answers, so B can register before A goes on.
registering_takes_a_row_only_while_the_registry_names_the_session() ->
    with_store(fun() ->
        Test = self(),
        AgentId = <<"f3-reg-1">>,
        meck:new(yuzu_gw_registry, [passthrough, no_link]),
        try
            meck:expect(yuzu_gw_registry, register_agent,
                        fun(Agent, Pid, <<"sess-A">> = Session, Plugins, Host, Req, Key) ->
                                Res = meck:passthrough([Agent, Pid, Session, Plugins, Host, Req, Key]),
                                Test ! {a_registered, Pid},
                                receive go -> ok after 5000 -> ok end,
                                Res;
                           (Agent, Pid, Session, Plugins, Host, Req, Key) ->
                                meck:passthrough([Agent, Pid, Session, Plugins, Host, Req, Key])
                        end),
            %% start_link waits for the registration answer, which A's hook holds: start A from a
            %% process of its own
            spawn(fun() -> Test ! {started, start_session(AgentId, <<"sess-A">>, Test)} end),
            A = receive {a_registered, APid} -> APid after 5000 -> erlang:error(a_not_registered) end,
            B = start_session(AgentId, <<"sess-B">>, self()),
            mark_row_for(AgentId, <<"sess-B">>),
            A ! go,
            receive {started, A} -> ok after 5000 -> erlang:error(a_not_started) end,
            {ok, _} = yuzu_gw_agent:get_info(A),
            ?assertMatch(#{session := <<"sess-B">>, state := owed}, yuzu_gw_guardian_store:owed(AgentId)),
            stop_agent(A), stop_agent(B)
        after
            meck:unload(yuzu_gw_registry)
        end,
        %% the other order (a session the registry names takes over an earlier one's row) is
        %% a_reconnect_keeps_the_owed_row_and_asks_the_new_session/0
        ok
    end).

%% A signal cast for another session's row reaches the session that is not the one the registry
%% names (a cast is a second step, the session was superseded since): it leaves the row. A live
%% session takes it over.
a_signal_for_another_sessions_row_is_taken_only_by_the_live_session() ->
    with_store(fun() ->
        AgentId = <<"f3-sig-1">>,
        A = start_session(AgentId, <<"sess-A">>, self()),
        B = start_session(AgentId, <<"sess-B">>, self()),
        mark_row_for(AgentId, <<"sess-old">>),
        meck:reset(telemetry),
        Id = yuzu_gw_guardian_signal:new_id(),
        %% to the superseded session A, straight to its process
        gen_statem:cast(A, {guardian_signal, hold, Id, false, <<"sess-old">>}),
        {ok, _} = yuzu_gw_agent:get_info(A),
        ?assertMatch(#{session := <<"sess-old">>}, yuzu_gw_guardian_store:owed(AgentId)),
        ?assertEqual([], owed_dropped_reasons()),
        %% to the live session B
        gen_statem:cast(B, {guardian_signal, hold, Id, false, <<"sess-old">>}),
        {ok, _} = yuzu_gw_agent:get_info(B),
        ?assertMatch(#{session := <<"sess-B">>, state := owed}, yuzu_gw_guardian_store:owed(AgentId)),
        ?assertEqual([], owed_dropped_reasons()),
        stop_agent(A), stop_agent(B)
    end).

%% The hold acknowledgement and hold id were the old session's. The new session here has no stream
%% yet, so no new hold replaces the id: a `held' the old session still sends must not mark the row.
a_rebound_row_forgets_the_old_sessions_hold() ->
    with_store(fun() ->
        AgentId = <<"rebind-1">>,
        A = start_session(AgentId, <<"sess-A">>, self()),
        ok = mark_row_for(AgentId, <<"sess-A">>),
        OldId = yuzu_gw_guardian_signal:new_id(),
        {ok, _} = yuzu_gw_guardian_store:stamp_hold(yuzu_gw_guardian_store:owed(AgentId), OldId, 1),
        {ok, _} = yuzu_gw_guardian_store:ack_hold(AgentId, OldId),
        B = start_session(AgentId, <<"sess-B">>, undefined),
        #{session := <<"sess-B">>, state := owed, hold_id := Rebound,
          hold_acked := false, peer := <<"127.0.0.1">>} = yuzu_gw_guardian_store:owed(AgentId),
        ?assertNotEqual(OldId, Rebound),
        A ! {stream_data, #{command_id => OldId, status => 'SUCCESS', output => <<"held">>}},
        {ok, _} = yuzu_gw_agent:get_info(A),
        ?assertMatch(#{hold_acked := false}, yuzu_gw_guardian_store:owed(AgentId)),
        gen_statem:cast(B, {stream_ready, self()}),
        {ok, #{state := streaming}} = yuzu_gw_agent:get_info(B),
        receive {send_command, #{action := <<"hold">>, command_id := NewId}} ->
                    ?assertNotEqual(OldId, NewId),
                    ?assertMatch(#{hold_id := NewId}, yuzu_gw_guardian_store:owed(AgentId))
        after 1000 -> ?assert(false, no_hold_for_the_new_session)
        end,
        stop_agent(A), stop_agent(B),
        ok = drain_commands()
    end).

%% The row changes between the read and the swap of the takeover: it is read again.
a_takeover_that_loses_its_swap_reads_again() ->
    with_store(fun() ->
        AgentId = <<"rebind-2">>,
        ok = mark_row_for(AgentId, <<"sess-old">>),
        Test = self(),
        Calls = atomics:new(1, []),
        meck:new(yuzu_gw_registry, [passthrough, no_link]),
        try
            meck:expect(yuzu_gw_registry, lookup_local_session,
                        fun(A) when A =:= AgentId, self() =/= Test ->
                                case atomics:add_get(Calls, 1, 1) of
                                    1 -> ok = mark_row_for(AgentId, <<"sess-old">>);
                                    _ -> ok
                                end,
                                meck:passthrough([A]);
                           (A) ->
                                meck:passthrough([A])
                        end),
            B = start_session(AgentId, <<"sess-B">>, undefined),
            ?assert(atomics:get(Calls, 1) >= 2),
            ?assertMatch(#{session := <<"sess-B">>, state := owed, gen := 2},
                         yuzu_gw_guardian_store:owed(AgentId)),
            stop_agent(B)
        after
            meck:unload(yuzu_gw_registry)
        end,
        ok = drain_commands()
    end).

%% A replay cast that reaches another session was never written, so the takeover puts no replay
%% floor on the row.
a_signal_for_another_sessions_asked_row_sets_no_replay_floor() ->
    with_store(fun() ->
        {Pid, AgentId} = start_agent(<<"rebind-3">>, self()),
        ok = mark_row_for(AgentId, <<"sess-old">>),
        AskId = yuzu_gw_guardian_signal:new_id(),
        {ok, _} = yuzu_gw_guardian_store:ask(AgentId, AskId, 1000),
        ok = yuzu_gw_agent:guardian_signal(AgentId, replay, AskId, false, <<"sess-old">>),
        {ok, _} = yuzu_gw_agent:get_info(Pid),
        ?assertMatch(#{session := <<"sess-rebind-3">>, state := owed, ask_id := undefined,
                       not_before_ms := 0},
                     yuzu_gw_guardian_store:owed(AgentId)),
        stop_agent(Pid),
        ok = drain_commands()
    end).

session_end_leaves_rows_for_the_next_session() ->
    with_store(fun() ->
        {Pid, AgentId} = start_agent(<<"own-10">>, self()),
        ok = yuzu_gw_guardian_store:mark_owed(AgentId, #{session => <<"an-older-session">>,
                                                          peer => <<"p">>, from => upstream}, 0),
        Pid ! stream_closed,
        ok = wait_for_death(Pid, 2000),
        ?assertMatch(#{session := <<"an-older-session">>, state := owed},
                     yuzu_gw_guardian_store:owed(AgentId)),
        {Pid2, AgentId} = start_agent(AgentId, self()),
        ?assertMatch(#{session := <<"sess-own-10">>, state := owed},
                     yuzu_gw_guardian_store:owed(AgentId)),
        Pid2 ! stream_closed,
        ok = wait_for_death(Pid2, 2000),
        ?assertEqual(owed, owed_state(AgentId)),
        ok = drain_commands()
    end).

%% The older session of an agent that reconnected keeps running after the registry stops
%% routing the agent to it; when it ends it must not delete a row marked for the new one.
superseded_session_end_keeps_the_new_rows() ->
    with_store(fun() ->
        {Old, AgentId} = start_agent(<<"own-6">>, self()),
        {New, AgentId} = start_agent(<<"own-6">>, self()),
        ?assertNotEqual(Old, New),
        ok = mark_own_row(AgentId),
        Old ! stream_closed,
        ok = wait_for_death(Old, 2000),
        ?assertEqual(owed, owed_state(AgentId)),
        ?assert(is_process_alive(New)),
        New ! stream_closed,
        ok = wait_for_death(New, 2000),
        ?assertEqual(owed, owed_state(AgentId))
    end).

%% UP3-4: a row with NO session (an owner restart or a silent registry made it, adopt_row/3) is any
%% session's, so no session's end deletes it: only the session that owns a row may drop it. It
%% waits for the session that comes back, or for the absence reaper (600 s, counted `absent').
a_session_end_leaves_a_row_that_names_no_session() ->
    with_store(fun() ->
        {Old, AgentId} = start_agent(<<"own-11">>, self()),
        {New, AgentId} = start_agent(<<"own-11">>, self()),
        ok = yuzu_gw_guardian_store:mark_owed(AgentId, 0),
        ?assertMatch(#{session := undefined}, yuzu_gw_guardian_store:owed(AgentId)),
        %% a superseded session ends while the registry names the live one, and then the live
        %% one ends with nothing registered: neither is the row's owner
        Old ! stream_closed,
        ok = wait_for_death(Old, 2000),
        ?assertMatch(#{session := undefined, state := owed}, yuzu_gw_guardian_store:owed(AgentId)),
        meck:reset(telemetry),
        New ! stream_closed,
        ok = wait_for_death(New, 2000),
        ?assertMatch(#{session := undefined, state := owed}, yuzu_gw_guardian_store:owed(AgentId)),
        ?assertEqual([], owed_dropped_reasons()),
        ?assertEqual(1, yuzu_gw_guardian_store:owed_count())
    end).

%% #11101: a `no_custody' row is the ending session's proof and goes with it; it owes nothing, so
%% nothing is counted.
a_session_end_deletes_its_no_custody_row() ->
    with_store(fun() ->
        {Pid, AgentId} = start_agent(<<"own-13">>, self()),
        ok = mark_own_row(AgentId),
        true = ets:update_element(yuzu_gw_guardian_hold, {owed, AgentId}, {2, no_custody}),
        meck:reset(telemetry),
        Pid ! stream_closed,
        ok = wait_for_death(Pid, 2000),
        ?assertEqual(none, owed_state(AgentId)),
        ?assertEqual([], owed_dropped_reasons())
    end).

%% The row of the session start_agent/2 makes for AgentId.
mark_own_row(AgentId) ->
    yuzu_gw_guardian_store:mark_owed(AgentId, #{session => <<"sess-", AgentId/binary>>,
                                                peer => <<"p">>, from => session}, 0).

owed_dropped_reasons() ->
    [Reason || {_, {telemetry, execute, [[yuzu, gw, guardian, owed_dropped], _, #{reason := Reason}]}, _}
                   <- meck:history(telemetry)].

stops_on_close() ->
    {Pid, AgentId} = start_agent(<<"soc-1">>, self()),
    ?assert(is_process_alive(Pid)),
    ?assertMatch({ok, _}, yuzu_gw_registry:lookup(AgentId)),
    %% Simulate gRPC stream close.
    Pid ! stream_closed,
    ok = wait_for_death(Pid, 2000),
    %% Registry must be cleaned up.
    ?assertEqual(error, yuzu_gw_registry:lookup(AgentId)).

stops_on_error() ->
    {Pid, AgentId} = start_agent(<<"soe-1">>, self()),
    Pid ! {stream_error, some_error},
    ok = wait_for_death(Pid, 2000),
    ?assertEqual(error, yuzu_gw_registry:lookup(AgentId)).

%% HA WS-4 #4324: stream_home_id is minted ONCE in init/1 and must be the
%% SAME value on the CONNECTED call (made during start_agent's init/1) and
%% the later DISCONNECTED call (do_cleanup, triggered by stream_closed) for
%% one process instance. Correctness is structurally guaranteed today (a
%% single #data{} construction site + record-update syntax on every
%% transition, verified by code review) -- this locks it with a real
%% assertion so a future edit that re-mints the id on a second call site
%% regresses loudly instead of silently.
stream_home_id_identical_on_connect_and_disconnect() ->
    {Pid, AgentId} = start_agent(<<"shi-1">>, self()),
    Pid ! stream_closed,
    ok = wait_for_death(Pid, 2000),
    %% The process is dead, so no further call can arrive: waiting for 2
    %% still proves "exactly 2".
    NotifyCalls = await_notify_calls(AgentId, 2),
    ?assertEqual(2, length(NotifyCalls)), % exactly one CONNECTED, one DISCONNECTED
    [ConnectedArgs, DisconnectedArgs] = NotifyCalls,
    ?assertEqual(connected, lists:nth(3, ConnectedArgs)),
    ?assertEqual(disconnected, lists:nth(3, DisconnectedArgs)),
    ConnectedHomeId = lists:nth(5, ConnectedArgs),
    DisconnectedHomeId = lists:nth(5, DisconnectedArgs),
    ?assert(is_binary(ConnectedHomeId)),
    ?assertNotEqual(<<>>, ConnectedHomeId), % genuinely minted, not left empty
    ?assertEqual(ConnectedHomeId, DisconnectedHomeId).

reannounce_same_session_resends_connected() ->
    %% HA WS-4 4.4 (`#4246` #6): reannounce/2 for THIS process's own
    %% session must re-send CONNECTED — the mechanism that converges the
    %% server's freshly-installed AgentSession after a replay-adopted
    %% ProxyRegister wipes its gateway_node/wire_capabilities/
    %% stream_home_id (gateway_service_impl.cpp's ProxyRegister).
    {Pid, AgentId} = start_agent(<<"rsc-1">>, self()),
    SessionId = <<"sess-", AgentId/binary>>,
    meck:reset(yuzu_gw_upstream), % discard the init/1 CONNECTED call
    ok = yuzu_gw_agent:reannounce(Pid, SessionId),
    %% reannounce/2 is a cast; get_info/1 is a call from this same process,
    %% so its reply proves the cast was handled and every notify it makes has
    %% been issued. Waiting for 1 then still proves "exactly 1".
    {ok, _} = yuzu_gw_agent:get_info(Pid),
    NotifyCalls = await_notify_calls(AgentId, 1),
    ?assertEqual(1, length(NotifyCalls)),
    [Args] = NotifyCalls,
    ?assertEqual(SessionId, lists:nth(2, Args)),
    ?assertEqual(connected, lists:nth(3, Args)),
    stop_agent(Pid).

reannounce_different_session_ignored() ->
    %% A reannounce for a session this process no longer holds (it moved
    %% on to a different one, or a stale drip entry) must be a no-op —
    %% the process's own subsequent reconnect already carries the correct
    %% placement.
    {Pid, AgentId} = start_agent(<<"rdi-1">>, self()),
    meck:reset(yuzu_gw_upstream), % discard the init/1 CONNECTED call
    ok = yuzu_gw_agent:reannounce(Pid, <<"sess-someone-else">>),
    %% Barrier: the get_info/1 reply proves the reannounce cast was handled.
    %% The fixed sleep after it is a NEGATIVE check ("no notify arrived"): it
    %% gives a wrongly-issued call's async meck history cast time to land, so
    %% it is kept rather than polled.
    {ok, _} = yuzu_gw_agent:get_info(Pid),
    timer:sleep(20),
    Calls = meck:history(yuzu_gw_upstream),
    NotifyCalls = [Args || {_, {yuzu_gw_upstream, notify_stream_status, Args}, _} <- Calls,
                            lists:nth(1, Args) =:= AgentId],
    ?assertEqual(0, length(NotifyCalls)),
    stop_agent(Pid).

disconnect_notifies_pending() ->
    {Pid, _AgentId} = start_agent(<<"dnp-1">>, self()),
    FanoutRef = make_ref(),
    Cmd = #{command_id => <<"cmd-d1">>, plugin => <<"svc">>},
    yuzu_gw_agent:dispatch(Pid, Cmd, {self(), FanoutRef}),
    receive {send_command, _} -> ok after 1000 -> ok end,
    timer:sleep(20),
    %% Disconnect the agent.
    Pid ! stream_closed,
    %% We should receive a command_error for the pending command.
    receive
        {command_error, FanoutRef, <<"dnp-1">>, agent_disconnected} -> ok
    after 2000 ->
        ?assert(false, "Expected command_error agent_disconnected")
    end.

get_info_works() ->
    {Pid, _} = start_agent(<<"gi-1">>, self()),
    {ok, Info} = yuzu_gw_agent:get_info(Pid),
    ?assertEqual(<<"gi-1">>, maps:get(agent_id, Info)),
    ?assertEqual(streaming, maps:get(state, Info)),
    ?assert(is_integer(maps:get(connected_at, Info))),
    stop_agent(Pid).

%% The owner keeps the hostname alone (measured 2026-10-26): the hostname
%% field replaces the whole AgentInfo.
%% An owner started directly (no owner_key) keeps its RegisterRequest in
%% register_req, and so one copy of the AgentInfo there; the hostname field
%% must not add a second. A marker in another AgentInfo field therefore occurs
%% exactly once in the process's state (twice in earlier builds), and get_info/1
%% still answers hostname and plugins.
owner_keeps_hostname_not_agent_info() ->
    Marker = <<"MARKER-g1-description">>,
    AgentInfo = #{hostname => <<"host-g1">>,
                  platform => #{os => <<"linux">>},
                  plugins  => [#{name => <<"svc">>, description => Marker}]},
    Args = #{agent_id     => <<"g1-1">>,
             session_id   => <<"sess-g1-1">>,
             stream_pid   => self(),
             agent_info   => AgentInfo,
             register_req => #{info => AgentInfo},
             peer_addr    => <<"127.0.0.1">>},
    {ok, Pid} = yuzu_gw_agent:start_link(Args),
    unlink(Pid),
    {ok, Info} = yuzu_gw_agent:get_info(Pid),
    ?assertEqual(<<"host-g1">>, maps:get(hostname, Info)),
    ?assertEqual([<<"svc">>], maps:get(plugins, Info)),
    ?assertNot(maps:is_key(agent_info, Info)),
    {_State, Data} = sys:get_state(Pid),
    ?assertEqual(1, length(binary:matches(term_to_binary(Data), Marker))),
    stop_agent(Pid).

%% The hostname is read from a binary key or an atom key of the AgentInfo,
%% and is <<>> when the AgentInfo has none.
hostname_key_shapes() ->
    Cases = [{<<"g1-key-bin">>, #{<<"hostname">> => <<"h">>}, <<"h">>},
             {<<"g1-key-atom">>, #{hostname => <<"h">>}, <<"h">>},
             {<<"g1-key-none">>, #{}, <<>>}],
    lists:foreach(
      fun({Id, Info, Want}) ->
              {ok, Pid} = yuzu_gw_agent:start_link(#{agent_id   => Id,
                                                      session_id => <<Id/binary, "-s">>,
                                                      stream_pid => self(),
                                                      agent_info => Info,
                                                      peer_addr  => <<"127.0.0.1">>}),
              unlink(Pid),
              {ok, Got} = yuzu_gw_agent:get_info(Pid),
              ?assertEqual({Id, Want}, {Id, maps:get(hostname, Got)}),
              stop_agent(Pid)
      end, Cases).

%% code_change/4 called directly on a record from before both owner restart
%% (no owner_key) and the hostname-only owner (one element short, the AgentInfo
%% map in the hostname slot). The tuple is built from a live owner's state, so the
%% test does not hard-code the record: the hostname slot is the one element
%% holding the owner's unique hostname, and the last element is dropped.
code_change_pure_pre_g1_tuple() ->
    Id = <<"g1-cc-pure">>,
    {ok, Pid} = yuzu_gw_agent:start_link(#{agent_id   => Id,
                                            session_id => <<Id/binary, "-s">>,
                                            stream_pid => self(),
                                            agent_info => #{hostname => <<"h-cc-pure-slot">>},
                                            peer_addr  => <<"127.0.0.1">>}),
    unlink(Pid),
    {State, Live} = sys:get_state(Pid),
    stop_agent(Pid),
    Elems = tuple_to_list(Live),
    [Slot] = [I || {I, E} <- lists:zip(lists:seq(1, length(Elems)), Elems),
                   E =:= <<"h-cc-pure-slot">>],
    Size = tuple_size(Live),
    Short = erlang:delete_element(Size, Live),
    Cases = [{#{<<"hostname">> => <<"h">>, <<"plugins">> => []}, <<"h">>},
             {#{hostname => <<"h">>, plugins => []}, <<"h">>},
             {#{plugins => []}, <<>>}],
    lists:foreach(
      fun({Info, Want}) ->
              Old = setelement(Slot, Short, Info),
              {ok, State, New} = yuzu_gw_agent:code_change(old_vsn, State, Old, []),
              ?assertEqual(Size, tuple_size(New)),
              ?assertEqual(Want, element(Slot, New)),
              ?assertEqual(undefined, element(Size, New))
      end, Cases).

%% The owner keeps the hostname alone: a #data record from an earlier build
%% holds the whole AgentInfo map in the hostname position. code_change/4
%% reduces it to the hostname, and the upgraded owner still answers get_info/1 and dispatches.
code_change_reduces_agent_info_to_hostname() ->
    Args = #{agent_id   => <<"g1-cc">>,
             session_id => <<"sess-g1-cc">>,
             stream_pid => self(),
             agent_info => #{hostname => <<"host-g1-cc">>,
                             plugins  => [#{name => <<"svc">>}]},
             peer_addr  => <<"127.0.0.1">>},
    {ok, Pid} = yuzu_gw_agent:start_link(Args),
    unlink(Pid),
    OldInfo = #{hostname => <<"host-g1-cc">>, plugins => [#{name => <<"svc">>}]},
    %% Put the old AgentInfo map where the hostname is: the only field of the
    %% record that holds the binary <<"host-g1-cc">>.
    Upgrade = fun(<<"host-g1-cc">>) -> OldInfo; (Other) -> Other end,
    _ = sys:replace_state(Pid, fun({St, Data}) ->
                                       {St, list_to_tuple([Upgrade(E) || E <- tuple_to_list(Data)])}
                               end),
    {_, Old} = sys:get_state(Pid),
    ?assert(lists:member(OldInfo, tuple_to_list(Old))),
    ok = sys:suspend(Pid),
    ok = sys:change_code(Pid, yuzu_gw_agent, old_vsn, []),
    ok = sys:resume(Pid),
    {_, New} = sys:get_state(Pid),
    ?assertNot(lists:member(OldInfo, tuple_to_list(New))),
    {ok, Info} = yuzu_gw_agent:get_info(Pid),
    ?assertEqual(<<"host-g1-cc">>, maps:get(hostname, Info)),
    yuzu_gw_agent:dispatch(Pid, #{command_id => <<"cmd-g1-cc">>, plugin => <<"svc">>},
                           {self(), make_ref()}),
    receive {send_command, _} -> ok
    after 2000 -> ?assert(false, "Expected {send_command, _} after code_change")
    end,
    stop_agent(Pid).

stream_handler_death() ->
    %% Start agent with a separate process as stream_pid.
    StreamHandler = spawn(fun() -> receive stop -> ok end end),
    Args = #{agent_id   => <<"shd-1">>,
             session_id => <<"sess-shd-1">>,
             stream_pid => StreamHandler,
             agent_info => #{plugins => [#{name => <<"svc">>}]},
             peer_addr  => <<"127.0.0.1">>},
    {ok, Pid} = yuzu_gw_agent:start_link(Args),
    unlink(Pid),
    timer:sleep(20),

    %% Verify agent is streaming.
    {ok, Info} = yuzu_gw_agent:get_info(Pid),
    ?assertEqual(streaming, maps:get(state, Info)),

    %% Kill the stream handler — agent should detect via monitor.
    exit(StreamHandler, kill),

    %% Agent should transition to disconnected and stop.
    ok = wait_for_death(Pid, 2000),
    ?assertEqual(error, yuzu_gw_registry:lookup(<<"shd-1">>)).

stream_handler_death_connecting() ->
    %% Start in connecting state with a stream_pid that dies.
    StreamHandler = spawn(fun() -> receive stop -> ok end end),
    Args = #{agent_id   => <<"shdc-1">>,
             session_id => <<"sess-shdc-1">>,
             stream_pid => StreamHandler,
             agent_info => #{plugins => []},
             peer_addr  => <<"127.0.0.1">>},
    {ok, Pid} = yuzu_gw_agent:start_link(Args),
    unlink(Pid),
    timer:sleep(20),

    %% Agent starts in streaming since stream_pid was provided.
    %% To test connecting state, start with undefined then supply pid.
    %% Let's test with a direct pid that dies immediately instead.
    %% Actually, if stream_pid is provided, it starts in streaming.
    %% So let's test: start in connecting (undefined), send stream_ready
    %% with a process that then dies.
    {Pid2, _} = start_agent(<<"shdc-2">>, undefined),
    StreamHandler2 = spawn(fun() -> receive stop -> ok end end),
    gen_statem:cast(Pid2, {stream_ready, StreamHandler2}),
    timer:sleep(20),

    {ok, Info2} = yuzu_gw_agent:get_info(Pid2),
    ?assertEqual(streaming, maps:get(state, Info2)),

    %% Kill the stream handler.
    exit(StreamHandler2, kill),
    ok = wait_for_death(Pid2, 2000),
    ?assertEqual(error, yuzu_gw_registry:lookup(<<"shdc-2">>)),

    %% Cleanup the first agent.
    case is_process_alive(Pid) of
        true  -> yuzu_gw_agent:disconnect(Pid), wait_for_death(Pid, 1000);
        false -> ok
    end.

%%%===================================================================
%%% Helpers
%%%===================================================================

start_agent(AgentId, StreamPid) ->
    Args = #{agent_id   => AgentId,
             session_id => <<"sess-", AgentId/binary>>,
             stream_pid => StreamPid,
             agent_info => #{plugins => [#{name => <<"svc">>}]},
             peer_addr  => <<"127.0.0.1">>},
    {ok, Pid} = yuzu_gw_agent:start_link(Args),
    unlink(Pid),
    %% Barrier: start_link/1 returns once the registration is decided, which is before the
    %% state-enter of `streaming' runs in the agent's own process. Without this call a row
    %% the test marks next can land before that entry, which then writes a hold to the stream
    %% (this test process) that no test reads, and the next test's "nothing written" receive
    %% takes it.
    {ok, _} = yuzu_gw_agent:get_info(Pid),
    {Pid, AgentId}.

%% Poll meck history until at least N notify_stream_status calls for AgentId
%% are recorded (or a 2s deadline passes), and return them in call order.
%% meck records each call with an async cast to its own process, so reading
%% history right after the agent acted (or after a fixed sleep) is an
%% UPPER-bound race on a loaded runner (#4851 runs this suite on macOS CI for
%% the first time; BigMags shares its CPU between two agents). Callers first
%% make sure no further call can be made (a get_info/1 barrier, or the process
%% is dead), and the calls already made were cast to meck before that, so
%% waiting for N and then asserting the exact count is no weaker than the old
%% fixed sleep.
await_notify_calls(AgentId, N) ->
    await_notify_calls(AgentId, N, erlang:monotonic_time(millisecond) + 2000).

await_notify_calls(AgentId, N, Deadline) ->
    Calls = [Args || {_, {yuzu_gw_upstream, notify_stream_status, Args}, _}
                         <- meck:history(yuzu_gw_upstream),
                     lists:nth(1, Args) =:= AgentId],
    case length(Calls) < N andalso erlang:monotonic_time(millisecond) < Deadline of
        true -> timer:sleep(10), await_notify_calls(AgentId, N, Deadline);
        false -> Calls
    end.

stop_agent(Pid) ->
    case is_process_alive(Pid) of
        true ->
            yuzu_gw_agent:disconnect(Pid),
            wait_for_death(Pid, 2000);
        false ->
            ok
    end.

wait_for_death(Pid, Timeout) ->
    MonRef = monitor(process, Pid),
    receive
        {'DOWN', MonRef, process, Pid, _} -> ok
    after Timeout ->
        demonitor(MonRef, [flush]),
        ?assert(false, {process_still_alive, Pid})
    end.

%% hostname_of/1 keeps the record's `hostname :: binary()' type true: a
%% binary under either key passes through, anything else becomes <<>>.
hostname_of_is_always_binary_test_() ->
    [?_assertEqual(<<"h1">>, yuzu_gw_agent:hostname_of(#{hostname => <<"h1">>})),
     ?_assertEqual(<<"h2">>, yuzu_gw_agent:hostname_of(#{<<"hostname">> => <<"h2">>})),
     ?_assertEqual(<<>>, yuzu_gw_agent:hostname_of(#{})),
     ?_assertEqual(<<>>, yuzu_gw_agent:hostname_of(#{hostname => undefined})),
     ?_assertEqual(<<>>, yuzu_gw_agent:hostname_of(#{hostname => "a-list"}))].
