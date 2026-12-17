%%%-------------------------------------------------------------------
%%% @doc Unit tests for the Guardian side-channel classifier.
%%%
%%% Covers the pure paths: frame classification (is_guardian_frame/1) and
%%% intercept/2's `passthrough` decision (no side effect). The `forwarded`
%%% branch casts into the yuzu_gw_upstream gen_server and is exercised
%%% end-to-end in the gateway UAT, not here.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_guardian_tests).
-include_lib("eunit/include/eunit.hrl").

%% gpb maps decode yields atom keys — the production shape.
is_guardian_frame_atom_key_test() ->
    ?assert(yuzu_gw_guardian:is_guardian_frame(
              #{plugin => <<"__guard__">>, action => <<"event">>})).

%% Binary-key fallback (matches yuzu_gw_agent's command_id/plugin reads).
is_guardian_frame_binary_key_test() ->
    ?assert(yuzu_gw_guardian:is_guardian_frame(
              #{<<"plugin">> => <<"__guard__">>})).

non_guardian_plugin_test() ->
    ?assertNot(yuzu_gw_guardian:is_guardian_frame(
                 #{plugin => <<"inventory">>, command_id => <<"c1">>})).

missing_plugin_field_test() ->
    %% A normal command response has no `plugin` field.
    ?assertNot(yuzu_gw_guardian:is_guardian_frame(
                 #{command_id => <<"c1">>, status => 'SUCCESS'})).

non_map_frame_test() ->
    %% Defensive: a malformed (non-map) frame must not crash the classifier.
    ?assertNot(yuzu_gw_guardian:is_guardian_frame(<<"garbage">>)),
    ?assertNot(yuzu_gw_guardian:is_guardian_frame(undefined)).

intercept_passthrough_test() ->
    %% A non-Guardian frame returns passthrough with no upstream interaction.
    ?assertEqual(passthrough,
                 yuzu_gw_guardian:intercept(<<"agent-1">>,
                                            #{plugin => <<"inventory">>,
                                              command_id => <<"c1">>})).

%% H2 / #1209: a "__guard__" frame that carries a command_id is a SOLICITED reply
%% (get_status / push_rules), NOT an unsolicited event. It must classify as
%% non-guardian so it takes the normal command-correlation path and its `pending`
%% entry completes — intercepting it would strand the pending entry and drop the
%% reply. Covers both key shapes.
solicited_guard_reply_atom_key_not_event_test() ->
    ?assertNot(yuzu_gw_guardian:is_guardian_frame(
                 #{plugin => <<"__guard__">>, command_id => <<"__guard__-push-123">>})).

solicited_guard_reply_binary_key_not_event_test() ->
    ?assertNot(yuzu_gw_guardian:is_guardian_frame(
                 #{<<"plugin">> => <<"__guard__">>,
                   <<"command_id">> => <<"__guard__-push-123">>})).

%% Empty-string / empty-binary command_id is still an unsolicited event.
empty_command_id_is_event_test() ->
    ?assert(yuzu_gw_guardian:is_guardian_frame(
              #{plugin => <<"__guard__">>, command_id => <<>>})).

intercept_solicited_guard_reply_passthrough_test() ->
    %% The solicited reply must pass through (no upstream forward).
    ?assertEqual(passthrough,
                 yuzu_gw_guardian:intercept(<<"agent-1">>,
                                            #{plugin => <<"__guard__">>,
                                              command_id => <<"__guard__-push-9">>})).

%%--------------------------------------------------------------------
%% The give-up table (plan 3.1): one source for the counters, the owed marking
%% and the balance.
%%--------------------------------------------------------------------

%% Every reason, its counter, whether it marks the agent owed and whether the forward
%% had been accepted. Written out so a changed row is a changed test.
give_up_table_test() ->
    D = fun(Counter, Owed, After) ->
            #{counter => Counter, owed => Owed, after_acceptance => After}
        end,
    ?assertEqual(
       [{ttl,         D(returned, true,  true)},
        {attempts,    D(returned, true,  true)},
        {crashed,     D(returned, true,  true)},
        {queue_full,  D(returned, true,  false)},
        {bytes_full,  D(returned, true,  false)},
        {agent_full,  D(returned, true,  false)},
        {peer_full,   D(returned, true,  false)},
        {poison,      D(returned, true,  true)},
        {server_rejecting, D(returned, true, true)},
        {rejected,    D(lost,     false, true)},
        {too_large,   D(lost,     false, false)},
        {unavailable, D(lost,     false, false)},
        %% plan v3 row 9: what an owing reason becomes once the agent has shown it keeps no copy
        {no_custody,  D(lost,     false, true)},
        {no_custody_refused, D(lost, false, false)}],
       [{R, yuzu_gw_guardian:disposition(R)} || R <- yuzu_gw_guardian:reasons()]).

%% A report a replay cannot fix is never owed: too large, or refused by the server as a request
%% fault. No table is a defect. FLIPPED (plan v3 row 5): `poison' is not in this list: the fleet
%% showing the report to be the problem is the gateway's inference, never a reason to end it.
what_a_replay_cannot_fix_is_never_owed_test() ->
    [?assertMatch(#{owed := false, counter := lost}, yuzu_gw_guardian:disposition(R))
     || R <- [too_large, rejected, unavailable, no_custody, no_custody_refused]],
    ?assertMatch(#{owed := true, counter := returned, after_acceptance := true},
                 yuzu_gw_guardian:disposition(poison)),
    %% R4: INVALID_ARGUMENT as a fault of the server (the brake) is owed; a lone one is `rejected'
    ?assertMatch(#{owed := true, counter := returned, after_acceptance := true},
                 yuzu_gw_guardian:disposition(server_rejecting)).

%% Whatever marks an agent owed is returned to it, never counted lost: owed means the
%% agent is asked to send again.
owed_reasons_are_all_returned_test() ->
    ?assertEqual(lists:sort(yuzu_gw_guardian:owed_reasons()),
                 lists:sort(yuzu_gw_guardian:returned_reasons())),
    ?assertEqual(lists:sort([ttl, attempts, crashed, poison, server_rejecting, queue_full, bytes_full, peer_full,
                            agent_full]),
                 lists:sort(yuzu_gw_guardian:owed_reasons())).

%% The two counters' label sets partition the reasons: none in both, none in neither.
the_two_counters_partition_the_reasons_test() ->
    Returned = yuzu_gw_guardian:returned_reasons(),
    Lost = yuzu_gw_guardian:lost_reasons(),
    ?assertEqual([], [R || R <- Returned, lists:member(R, Lost)]),
    ?assertEqual(lists:sort(yuzu_gw_guardian:reasons()), lists:sort(Returned ++ Lost)),
    ?assertEqual(length(yuzu_gw_guardian:reasons()),
                 length(lists:usort(yuzu_gw_guardian:reasons()))).

%% The reasons that end an ACCEPTED forward (the balance's terms) and the refusals at
%% admission, which were never accepted.
after_acceptance_split_test() ->
    ?assertEqual(lists:sort([ttl, attempts, crashed, poison, server_rejecting, rejected, no_custody]),
                 lists:sort(yuzu_gw_guardian:after_acceptance_reasons())),
    Refused = [R || R <- yuzu_gw_guardian:reasons(),
                    not lists:member(R, yuzu_gw_guardian:after_acceptance_reasons())],
    ?assertEqual(lists:sort([queue_full, bytes_full, agent_full, peer_full, too_large, unavailable,
                             no_custody_refused]),
                 lists:sort(Refused)).

%% An unknown reason is a defect of the caller, not a quietly counted one.
an_unknown_reason_has_no_disposition_test() ->
    ?assertError({badmatch, false}, yuzu_gw_guardian:disposition(bogus)).
