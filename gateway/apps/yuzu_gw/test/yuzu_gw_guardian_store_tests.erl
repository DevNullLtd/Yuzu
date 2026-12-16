%%%-------------------------------------------------------------------
%%% @doc Unit tests for yuzu_gw_guardian_store, the ETS-backed hold store for
%%% Guardian forwards (see its module doc for the contract).
%%%
%%% Each test creates the table in its own process (so that process owns it, as
%%% yuzu_gw_sup does in production) with the bounds set through the application
%%% environment, and removes the table and the keys afterwards.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_guardian_store_tests).
-include_lib("eunit/include/eunit.hrl").

-define(KEYS, [guardian_hold_max, guardian_hold_max_bytes, guardian_hold_max_per_agent,
               guardian_hold_ttl_ms]).

%% Run Fun with a fresh table whose bounds come from Env (a proplist of the
%% application keys); every other bound is its default.
with_store(Env, Fun) ->
    ok = yuzu_gw_guardian_store:delete_table(),
    [application:set_env(yuzu_gw, K, V) || {K, V} <- Env],
    ok = yuzu_gw_guardian_store:ensure_table(),
    try Fun()
    after
        yuzu_gw_guardian_store:delete_table(),
        [application:unset_env(yuzu_gw, K) || K <- ?KEYS]
    end.

frame(N) -> #{plugin => <<"__guard__">>, action => <<"event">>, command_id => <<>>,
              payload => <<N:32>>}.

%% A frame whose whole external size is exactly Bytes (at least min_frame_size()):
%% the store counts the full frame, so a test that needs an exact total builds
%% its frames with this.
frame_of_size(Bytes) when Bytes >= 0 ->
    Overhead = erlang:external_size(#{plugin => <<"__guard__">>, payload => <<>>}),
    true = Bytes >= Overhead,
    #{plugin => <<"__guard__">>, payload => binary:copy(<<0>>, Bytes - Overhead)}.

min_frame_size() ->
    erlang:external_size(#{plugin => <<"__guard__">>, payload => <<>>}).

%% What the store counts for a frame.
fb(Frame) -> yuzu_gw_guardian_store:frame_bytes(Frame).

admit_ok(Agent, Frame) ->
    {ok, Seq} = yuzu_gw_guardian_store:admit(Agent, Frame, 0),
    Seq.

%%--------------------------------------------------------------------
%% Defaults and environment
%%--------------------------------------------------------------------

defaults_test() ->
    with_store([], fun() ->
        ?assertEqual(#{max => 250000, max_bytes => 268435456, max_per_agent => 512,
                       ttl_ms => 600000}, yuzu_gw_guardian_store:limits()),
        ?assertEqual(600000, yuzu_gw_guardian_store:ttl_ms())
    end).

environment_keys_are_read_test() ->
    with_store([{guardian_hold_max, 2000}, {guardian_hold_max_bytes, 2097152},
                {guardian_hold_max_per_agent, 20}, {guardian_hold_ttl_ms, 30000}], fun() ->
        ?assertEqual(#{max => 2000, max_bytes => 2097152, max_per_agent => 20,
                       ttl_ms => 30000}, yuzu_gw_guardian_store:limits())
    end).

values_outside_the_valid_range_fall_back_to_the_default_test() ->
    with_store([{guardian_hold_max, 999}, {guardian_hold_max_bytes, 1048575},
                {guardian_hold_max_per_agent, 15}, {guardian_hold_ttl_ms, 600001}], fun() ->
        ?assertEqual(#{max => 250000, max_bytes => 268435456, max_per_agent => 512,
                       ttl_ms => 600000}, yuzu_gw_guardian_store:limits())
    end),
    with_store([{guardian_hold_max, 1000001}, {guardian_hold_max_bytes, 1073741825},
                {guardian_hold_max_per_agent, 10001}, {guardian_hold_ttl_ms, 9999}], fun() ->
        ?assertEqual(#{max => 250000, max_bytes => 268435456, max_per_agent => 512,
                       ttl_ms => 600000}, yuzu_gw_guardian_store:limits())
    end).

the_range_ends_are_accepted_test() ->
    with_store([{guardian_hold_max, 1000}, {guardian_hold_max_bytes, 1048576},
                {guardian_hold_max_per_agent, 16}, {guardian_hold_ttl_ms, 10000}], fun() ->
        ?assertEqual(#{max => 1000, max_bytes => 1048576, max_per_agent => 16,
                       ttl_ms => 10000}, yuzu_gw_guardian_store:limits())
    end),
    with_store([{guardian_hold_max, 1000000}, {guardian_hold_max_bytes, 1073741824},
                {guardian_hold_max_per_agent, 10000}, {guardian_hold_ttl_ms, 600000}], fun() ->
        ?assertEqual(#{max => 1000000, max_bytes => 1073741824, max_per_agent => 10000,
                       ttl_ms => 600000}, yuzu_gw_guardian_store:limits())
    end).

ensure_table_is_idempotent_test() ->
    with_store([], fun() ->
        Seq = admit_ok(a, frame(1)),
        ok = yuzu_gw_guardian_store:ensure_table(),
        ?assertEqual([Seq], [maps:get(seq, E) || E <- yuzu_gw_guardian_store:scan()])
    end).

the_table_is_unavailable_until_created_test() ->
    ok = yuzu_gw_guardian_store:delete_table(),
    ?assertEqual({error, unavailable}, yuzu_gw_guardian_store:admit(a, frame(1), 0)),
    ?assertEqual(#{max => 250000, max_bytes => 268435456, max_per_agent => 512,
                   ttl_ms => 600000}, yuzu_gw_guardian_store:limits()).

%%--------------------------------------------------------------------
%% Admission and the three bounds
%%--------------------------------------------------------------------

admit_stores_the_frame_verbatim_test() ->
    with_store([], fun() ->
        F = #{plugin => <<"__guard__">>, action => <<"event">>, command_id => <<>>,
              payload => <<1, 2, 3>>, extra => {any, [term]}},
        {ok, Seq} = yuzu_gw_guardian_store:admit(<<"agent-1">>, F, 42),
        ?assertEqual([#{seq => Seq, agent => <<"agent-1">>, frame => F, bytes => fb(F),
                        admitted_ms => 42, attempts => 0, in_flight => false}],
                     yuzu_gw_guardian_store:scan())
    end).

sequence_numbers_increase_test() ->
    with_store([], fun() ->
        Seqs = [admit_ok(a, frame(N)) || N <- lists:seq(1, 20)],
        ?assertEqual(Seqs, lists:sort(Seqs)),
        ?assertEqual(20, length(lists:usort(Seqs)))
    end).

frame_bytes_counts_the_whole_frame_test() ->
    [?assertEqual(erlang:external_size(F), yuzu_gw_guardian_store:frame_bytes(F))
     || F <- [#{payload => <<"hello">>}, #{<<"payload">> => <<"hello">>}, #{a => 1},
              #{payload => not_binary}, frame(7)]],
    %% the payload is not the whole frame
    ?assert(yuzu_gw_guardian_store:frame_bytes(#{payload => <<"hello">>}) > 5).

a_small_payload_with_a_large_output_field_counts_its_full_size_test() ->
    %% An agent controls the other CommandResponse fields too; they are held
    %% and forwarded verbatim, so they count against the byte cap.
    Big = #{plugin => <<"__guard__">>, payload => <<1, 2, 3>>,
            output => binary:copy(<<0>>, 600000)},
    ?assert(yuzu_gw_guardian_store:frame_bytes(Big) > 600000),
    with_store([{guardian_hold_max_bytes, 1048576}], fun() ->
        admit_ok(a, Big),
        ?assertEqual(#{count => 1, bytes => fb(Big)}, yuzu_gw_guardian_store:counts()),
        ?assertEqual({error, bytes_full}, yuzu_gw_guardian_store:admit(b, Big, 0)),
        ?assertEqual(#{count => 1, bytes => fb(Big)}, yuzu_gw_guardian_store:counts())
    end).

count_cap_test() ->
    with_store([{guardian_hold_max, 1000}, {guardian_hold_max_per_agent, 10000}], fun() ->
        [admit_ok(N rem 10, frame(N)) || N <- lists:seq(1, 1000)],
        ?assertEqual(#{count => 1000, bytes => 1000 * fb(frame(1))}, yuzu_gw_guardian_store:counts()),
        ?assertEqual({error, queue_full}, yuzu_gw_guardian_store:admit(0, frame(0), 0)),
        ?assertEqual({error, queue_full}, yuzu_gw_guardian_store:admit(99, frame(0), 0)),
        ?assertEqual(#{count => 1000, bytes => 1000 * fb(frame(1))}, yuzu_gw_guardian_store:counts()),
        ?assertEqual(0, yuzu_gw_guardian_store:agent_count(99))
    end).

byte_cap_test() ->
    with_store([{guardian_hold_max_bytes, 1048576}], fun() ->
        admit_ok(a, frame_of_size(524288)),
        admit_ok(b, frame_of_size(524288)),
        ?assertEqual(#{count => 2, bytes => 1048576}, yuzu_gw_guardian_store:counts()),
        %% not even one more byte
        ?assertEqual({error, bytes_full},
                     yuzu_gw_guardian_store:admit(c, frame_of_size(min_frame_size()), 0)),
        ?assertEqual(#{count => 2, bytes => 1048576}, yuzu_gw_guardian_store:counts()),
        ?assertEqual(0, yuzu_gw_guardian_store:agent_count(c))
    end).

a_frame_larger_than_the_byte_cap_is_refused_test() ->
    with_store([{guardian_hold_max_bytes, 1048576}], fun() ->
        ?assertEqual({error, bytes_full},
                     yuzu_gw_guardian_store:admit(a, frame_of_size(1048577), 0)),
        ?assertEqual(#{count => 0, bytes => 0}, yuzu_gw_guardian_store:counts()),
        ?assertEqual([], yuzu_gw_guardian_store:scan())
    end).

per_agent_cap_test() ->
    with_store([{guardian_hold_max_per_agent, 16}], fun() ->
        [admit_ok(a, frame(N)) || N <- lists:seq(1, 16)],
        ?assertEqual(16, yuzu_gw_guardian_store:agent_count(a)),
        ?assertEqual({error, agent_full}, yuzu_gw_guardian_store:admit(a, frame(17), 0)),
        ?assertEqual(16, yuzu_gw_guardian_store:agent_count(a)),
        %% the agent bound does not touch another agent
        ?assertMatch({ok, _}, yuzu_gw_guardian_store:admit(b, frame(1), 0)),
        ?assertEqual(#{count => 17, bytes => 17 * fb(frame(1))}, yuzu_gw_guardian_store:counts())
    end).

the_agent_bound_is_reported_before_the_node_bounds_test() ->
    with_store([{guardian_hold_max, 1000}, {guardian_hold_max_per_agent, 16}], fun() ->
        [admit_ok(N rem 100, frame(N)) || N <- lists:seq(1, 1000)],
        %% the node is full, and agent 0 holds 10 (not full): queue_full
        ?assertEqual({error, queue_full}, yuzu_gw_guardian_store:admit(0, frame(0), 0))
    end),
    with_store([{guardian_hold_max, 1000}, {guardian_hold_max_per_agent, 16}], fun() ->
        [admit_ok(a, frame(N)) || N <- lists:seq(1, 16)],
        [admit_ok({o, N}, frame(N)) || N <- lists:seq(1, 984)],
        ?assertEqual(1000, maps:get(count, yuzu_gw_guardian_store:counts())),
        %% both the agent and the node are at their bound: the agent is named
        ?assertEqual({error, agent_full}, yuzu_gw_guardian_store:admit(a, frame(0), 0))
    end).

a_refusal_never_evicts_or_alters_a_held_entry_test() ->
    with_store([{guardian_hold_max_per_agent, 16}], fun() ->
        Seqs = [admit_ok(a, frame(N)) || N <- lists:seq(1, 16)],
        {ok, _} = yuzu_gw_guardian_store:take(hd(Seqs)),
        ok = yuzu_gw_guardian_store:release(lists:nth(2, Seqs), 3),
        Before = yuzu_gw_guardian_store:scan(),
        CountsBefore = yuzu_gw_guardian_store:counts(),
        [?assertEqual({error, agent_full}, yuzu_gw_guardian_store:admit(a, frame(N), 0))
         || N <- lists:seq(100, 140)],
        ?assertEqual(Before, yuzu_gw_guardian_store:scan()),
        ?assertEqual(CountsBefore, yuzu_gw_guardian_store:counts()),
        ?assertEqual(16, yuzu_gw_guardian_store:agent_count(a))
    end),
    with_store([{guardian_hold_max_bytes, 1048576}], fun() ->
        S1 = admit_ok(a, frame_of_size(1048576)),
        Before = yuzu_gw_guardian_store:scan(),
        ?assertEqual({error, bytes_full}, yuzu_gw_guardian_store:admit(b, frame_of_size(min_frame_size()), 0)),
        ?assertEqual(Before, yuzu_gw_guardian_store:scan()),
        ?assertEqual([S1], [maps:get(seq, E) || E <- yuzu_gw_guardian_store:scan()])
    end).

concurrent_admission_never_exceeds_the_count_cap_test() ->
    with_store([{guardian_hold_max, 1000}, {guardian_hold_max_per_agent, 10000}], fun() ->
        Self = self(),
        Workers = [spawn_link(fun() ->
                                  Results = [yuzu_gw_guardian_store:admit({w, W}, frame(N), 0)
                                             || N <- lists:seq(1, 300)],
                                  Self ! {done, self(), length([ok || {ok, _} <- Results])}
                              end) || W <- lists:seq(1, 8)],
        Admitted = lists:sum([receive {done, P, N} -> N end || P <- Workers]),
        ?assertEqual(1000, Admitted),
        ?assertEqual(1000, maps:get(count, yuzu_gw_guardian_store:counts())),
        ?assertEqual(1000, length(yuzu_gw_guardian_store:scan())),
        ?assertEqual(1000, lists:sum([yuzu_gw_guardian_store:agent_count({w, W})
                                      || W <- lists:seq(1, 8)]))
    end).

%%--------------------------------------------------------------------
%% Delete frees the bounds
%%--------------------------------------------------------------------

delete_frees_count_bytes_and_agent_slot_test() ->
    with_store([{guardian_hold_max_per_agent, 16}], fun() ->
        Seqs = [admit_ok(a, frame_of_size(100)) || _ <- lists:seq(1, 16)],
        ?assertEqual({error, agent_full}, yuzu_gw_guardian_store:admit(a, frame(1), 0)),
        ok = yuzu_gw_guardian_store:delete(hd(Seqs)),
        ?assertEqual(15, yuzu_gw_guardian_store:agent_count(a)),
        ?assertEqual(#{count => 15, bytes => 1500}, yuzu_gw_guardian_store:counts()),
        ?assertMatch({ok, _}, yuzu_gw_guardian_store:admit(a, frame(1), 0))
    end).

delete_is_idempotent_and_frees_once_test() ->
    with_store([], fun() ->
        S1 = admit_ok(a, frame_of_size(100)),
        _S2 = admit_ok(a, frame_of_size(100)),
        ok = yuzu_gw_guardian_store:delete(S1),
        ok = yuzu_gw_guardian_store:delete(S1),
        ok = yuzu_gw_guardian_store:delete(999999),
        ?assertEqual(#{count => 1, bytes => 100}, yuzu_gw_guardian_store:counts()),
        ?assertEqual(1, yuzu_gw_guardian_store:agent_count(a))
    end).

an_agent_with_nothing_held_leaves_no_row_test() ->
    with_store([], fun() ->
        S = admit_ok(a, frame(1)),
        ok = yuzu_gw_guardian_store:delete(S),
        ?assertEqual(0, yuzu_gw_guardian_store:agent_count(a)),
        ?assertEqual([], ets:lookup(yuzu_gw_guardian_hold, {agent, a}))
    end).

a_refused_admission_leaves_no_agent_row_test() ->
    with_store([{guardian_hold_max_bytes, 1048576}], fun() ->
        ?assertEqual({error, bytes_full},
                     yuzu_gw_guardian_store:admit(b, frame_of_size(1048577), 0)),
        ?assertEqual([], ets:lookup(yuzu_gw_guardian_hold, {agent, b}))
    end).

%%--------------------------------------------------------------------
%% take, release, scan
%%--------------------------------------------------------------------

scan_returns_admission_order_and_keeps_per_agent_order_test() ->
    with_store([], fun() ->
        Order = [a, b, a, c, b, a, c],
        Seqs = [admit_ok(Ag, frame(N)) || {N, Ag} <- lists:zip(lists:seq(1, 7), Order)],
        Scan = yuzu_gw_guardian_store:scan(),
        ?assertEqual(Seqs, [maps:get(seq, E) || E <- Scan]),
        ?assertEqual(Order, [maps:get(agent, E) || E <- Scan]),
        ?assertEqual([<<1:32>>, <<3:32>>, <<6:32>>],
                     [maps:get(payload, maps:get(frame, E))
                      || E <- Scan, maps:get(agent, E) =:= a])
    end).

scan_of_an_empty_store_is_empty_test() ->
    with_store([], fun() -> ?assertEqual([], yuzu_gw_guardian_store:scan()) end).

take_marks_the_entry_in_flight_and_keeps_it_test() ->
    with_store([], fun() ->
        S = admit_ok(a, frame(1)),
        {ok, E} = yuzu_gw_guardian_store:take(S),
        ?assertMatch(#{seq := S, agent := a, attempts := 0, in_flight := true}, E),
        ?assertEqual(frame(1), maps:get(frame, E)),
        ?assertMatch([#{seq := S, in_flight := true}], yuzu_gw_guardian_store:scan()),
        ?assertEqual(#{count => 1, bytes => fb(frame(1))}, yuzu_gw_guardian_store:counts())
    end).

in_flight_entries_come_back_marked_in_a_scan_test() ->
    with_store([], fun() ->
        [S1, S2, S3] = [admit_ok(a, frame(N)) || N <- [1, 2, 3]],
        {ok, _} = yuzu_gw_guardian_store:take(S2),
        Scan = yuzu_gw_guardian_store:scan(),
        ?assertEqual([{S1, false}, {S2, true}, {S3, false}],
                     [{maps:get(seq, E), maps:get(in_flight, E)} || E <- Scan])
    end).

release_clears_the_mark_and_records_attempts_test() ->
    with_store([], fun() ->
        S = admit_ok(a, frame(1)),
        {ok, _} = yuzu_gw_guardian_store:take(S),
        ok = yuzu_gw_guardian_store:release(S, 4),
        ?assertMatch([#{seq := S, attempts := 4, in_flight := false}],
                     yuzu_gw_guardian_store:scan()),
        {ok, E} = yuzu_gw_guardian_store:take(S),
        ?assertMatch(#{attempts := 4, in_flight := true}, E)
    end).

take_and_release_of_a_missing_entry_are_gone_test() ->
    with_store([], fun() ->
        S = admit_ok(a, frame(1)),
        ok = yuzu_gw_guardian_store:delete(S),
        ?assertEqual(gone, yuzu_gw_guardian_store:take(S)),
        ?assertEqual(gone, yuzu_gw_guardian_store:release(S, 1)),
        ?assertEqual(gone, yuzu_gw_guardian_store:take(424242))
    end).

the_table_outlives_its_users_but_not_its_owner_test() ->
    %% the owner is the process that called ensure_table/0 (the supervisor in
    %% production): entries survive the death of a non-owner and go with the owner
    Self = self(),
    Owner = spawn(fun() ->
                      ok = yuzu_gw_guardian_store:delete_table(),
                      ok = yuzu_gw_guardian_store:ensure_table(),
                      Self ! owner_ready,
                      receive stop -> ok end
                  end),
    receive owner_ready -> ok end,
    try
        User = spawn(fun() ->
                         {ok, _} = yuzu_gw_guardian_store:admit(a, frame(1), 0),
                         Self ! admitted
                     end),
        receive admitted -> ok end,
        MRef = erlang:monitor(process, User),
        receive {'DOWN', MRef, process, User, _} -> ok end,
        ?assertEqual(1, length(yuzu_gw_guardian_store:scan())),
        MRef2 = erlang:monitor(process, Owner),
        Owner ! stop,
        receive {'DOWN', MRef2, process, Owner, _} -> ok end,
        ?assertEqual(undefined, ets:whereis(yuzu_gw_guardian_hold))
    after
        exit(Owner, kill),
        yuzu_gw_guardian_store:delete_table()
    end.

%%--------------------------------------------------------------------
%% TTL
%%--------------------------------------------------------------------

expiry_follows_the_ttl_test() ->
    with_store([{guardian_hold_ttl_ms, 10000}], fun() ->
        ?assertNot(yuzu_gw_guardian_store:expired(1000, 10999)),
        ?assert(yuzu_gw_guardian_store:expired(1000, 11000)),
        ?assert(yuzu_gw_guardian_store:expired(1000, 50000))
    end).

the_default_ttl_is_ten_minutes_test() ->
    with_store([], fun() ->
        ?assertNot(yuzu_gw_guardian_store:expired(0, 599999)),
        ?assert(yuzu_gw_guardian_store:expired(0, 600000))
    end).

admit_stamps_the_monotonic_time_test() ->
    with_store([], fun() ->
        T0 = erlang:monotonic_time(millisecond),
        {ok, _} = yuzu_gw_guardian_store:admit(a, frame(1)),
        T1 = erlang:monotonic_time(millisecond),
        [#{admitted_ms := At}] = yuzu_gw_guardian_store:scan(),
        ?assert(At >= T0 andalso At =< T1)
    end).

%%--------------------------------------------------------------------
%% oldest
%%--------------------------------------------------------------------

oldest_is_the_lowest_sequence_without_the_frame_test() ->
    with_store([], fun() ->
        ?assertEqual(none, yuzu_gw_guardian_store:oldest()),
        {ok, S1} = yuzu_gw_guardian_store:admit(a, frame(1), 100),
        {ok, S2} = yuzu_gw_guardian_store:admit(b, frame(2), 200),
        ?assertEqual({S1, a, 100, false}, yuzu_gw_guardian_store:oldest()),
        {ok, _} = yuzu_gw_guardian_store:take(S1),
        ?assertEqual({S1, a, 100, true}, yuzu_gw_guardian_store:oldest()),
        ok = yuzu_gw_guardian_store:delete(S1),
        ?assertEqual({S2, b, 200, false}, yuzu_gw_guardian_store:oldest()),
        ok = yuzu_gw_guardian_store:delete(S2),
        %% the agent rows and the meta row are not entries
        ?assertEqual(none, yuzu_gw_guardian_store:oldest())
    end).

oldest_without_a_table_is_none_test() ->
    ok = yuzu_gw_guardian_store:delete_table(),
    ?assertEqual(none, yuzu_gw_guardian_store:oldest()).

oldest_idle_skips_an_entry_in_flight_test() ->
    with_store([], fun() ->
        ?assertEqual(none, yuzu_gw_guardian_store:oldest_idle()),
        {ok, S1} = yuzu_gw_guardian_store:admit(a, frame(1), 100),
        {ok, S2} = yuzu_gw_guardian_store:admit(b, frame(2), 200),
        ?assertEqual({S1, a, 100, false}, yuzu_gw_guardian_store:oldest_idle()),
        {ok, _} = yuzu_gw_guardian_store:take(S1),
        ?assertEqual({S1, a, 100, true}, yuzu_gw_guardian_store:oldest()),
        ?assertEqual({S2, b, 200, false}, yuzu_gw_guardian_store:oldest_idle()),
        {ok, _} = yuzu_gw_guardian_store:take(S2),
        ?assertEqual(none, yuzu_gw_guardian_store:oldest_idle())
    end).

oldest_idle_without_a_table_is_none_test() ->
    ok = yuzu_gw_guardian_store:delete_table(),
    ?assertEqual(none, yuzu_gw_guardian_store:oldest_idle()).
