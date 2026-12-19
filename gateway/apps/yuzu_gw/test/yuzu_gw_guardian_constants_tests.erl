%%%-------------------------------------------------------------------
%%% @doc Pins the custody constants the gateway and the agent mirror (plan v3 section 10 row 6,
%%% section 8 "Mirrored constants").
%%%
%%% The values are written out here as literals, on purpose: a change to a constant must be a
%%% change to this test, in the same commit as the change to the agent's twin of it. The agent
%%% side (PR 4) has its own pin of the same numbers; neither side can drift alone without one of
%%% the two tests failing. Every module that uses a constant must read it through
%%% yuzu_gw_guardian_constants, never carry a literal of its own: the second half of the test.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_guardian_constants_tests).

-include_lib("eunit/include/eunit.hrl").

the_values_are_pinned_test() ->
    C = yuzu_gw_guardian_constants,
    ?assertEqual(131072, C:report_cap_bytes()),
    ?assertEqual(4096, C:frame_allowance_bytes()),
    ?assertEqual(384, C:tail_entries()),
    ?assertEqual(786432, C:tail_bytes()),
    ?assertEqual(600000, C:hold_ttl_ms()),
    ?assertEqual(900000, C:agent_trim_age_ms()),
    ?assertEqual(30000, C:replay_floor_ms()),
    ?assertEqual(384, C:min_per_agent_entries()),
    ?assertEqual(600000, C:backoff_max_ms()),
    ?assertEqual(30000, C:backoff_base_ms()),
    %% the brake: the per-agent return cap (3 returns of each of the tail's 384 reports) is the loop
    %% bound; the per-report cap of 3 is paused while it is ON and only sizes it; one bound for its
    %% three maps, clamped to an eighth of the hold's bytes a map at 150 B an entry
    ?assertEqual(1152, C:invalid_returns_per_agent()),
    ?assertEqual(3, C:invalid_returns_per_report()),
    ?assertEqual(3 * C:tail_entries(), C:invalid_returns_per_agent()),
    ?assertEqual(250000, C:invalid_tracked_max()),
    ?assertEqual(150, C:invalid_entry_bytes()),
    ?assertEqual(8, C:invalid_budget_share()),
    ?assertEqual(3600000, C:invalid_return_memory_ms()),
    ?assertEqual(3, C:invalid_burst_agents()),
    ?assertEqual(60000, C:invalid_burst_ms()),
    ?assertEqual({1, 4}, C:invalid_burst_fraction()),
    ?assertEqual(<<"gwg-">>, C:id_prefix()),
    ?assertEqual({<<"held">>, <<"done">>, <<"busy">>}, C:reply_words()),
    ?assertEqual({<<"hold">>, <<"replay">>}, C:signal_actions()),
    %% the agent's own words (agents/core/src/guardian_engine.cpp, agent.cpp): a FAILURE reply
    %% proves "no copy" only when it starts with one of them
    ?assertEqual([<<"unknown __guard__ action">>, <<"guardian engine not initialised">>],
                 C:no_copy_failure_prefixes()).

%% The tail is a count and a size that agree: 384 entries of the report cap would be far over
%% the byte tail, so the byte figure is its own number (768 KiB), and the per-agent minimum is
%% the tail so one replay round always fits.
the_tail_and_the_cap_agree_test() ->
    C = yuzu_gw_guardian_constants,
    ?assertEqual(C:tail_entries(), C:min_per_agent_entries()),
    ?assertEqual(768 * 1024, C:tail_bytes()),
    ?assert(C:tail_bytes() =< 1024 * 1024).

%% The agent keeps a report longer than the gateway holds it, by at least five minutes: the
%% gateway's hold gives a report up after hold_ttl_ms and may then ask the agent for it, so the
%% agent must still have it (the freeze a `hold' puts on the agent's trim is a second guard, not
%% the first). An agent's replay floor is under the shortest ask timeout, so a `busy' is never
%% read as no answer.
the_trim_age_outlives_the_hold_test() ->
    C = yuzu_gw_guardian_constants,
    ?assert(C:agent_trim_age_ms() - C:hold_ttl_ms() >= 300000),
    ?assert(C:replay_floor_ms() < yuzu_gw_guardian_signal:ask_timeout_ms()).

%% The modules that carry a constant agree with the module that owns it.
the_users_read_the_owner_test() ->
    C = yuzu_gw_guardian_constants,
    ?assertEqual(C:report_cap_bytes(), yuzu_gw_guardian_store:max_payload_bytes()),
    ?assertEqual(C:report_cap_bytes() + C:frame_allowance_bytes(),
                 yuzu_gw_guardian_store:max_frame_bytes()),
    ?assertEqual(C:hold_ttl_ms(), maps:get(ttl_ms, yuzu_gw_guardian_store:limits())),
    ?assertEqual(C:backoff_max_ms(), yuzu_gw_guardian_store:backoff_ms(1000)),
    ?assertEqual(C:backoff_base_ms(), yuzu_gw_guardian_store:backoff_ms(0)),
    ?assertEqual(C:tail_entries(), yuzu_gw_guardian_signal:reserve_entries()),
    ?assertEqual(C:tail_bytes(), yuzu_gw_guardian_signal:reserve_bytes()),
    Id = yuzu_gw_guardian_signal:new_id(),
    ?assertMatch(<<"gwg-", _/binary>>, Id),
    ?assertEqual(C:id_prefix(), binary:part(Id, 0, byte_size(C:id_prefix()))),
    {HeldW, DoneW, BusyW} = C:reply_words(),
    [?assertEqual({W, Id}, begin
                               {Tag, Id1} = yuzu_gw_guardian_signal:reply(
                                              #{status => 'SUCCESS', output => W, command_id => Id}),
                               {atom_to_binary(Tag, utf8), Id1}
                           end) || W <- [HeldW, DoneW, BusyW]],
    {HoldA, ReplayA} = C:signal_actions(),
    ?assertMatch(#{action := HoldA}, yuzu_gw_guardian_signal:command(hold)),
    ?assertMatch(#{action := ReplayA}, yuzu_gw_guardian_signal:command(replay)).
