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

-export([log/2]).

-define(MIB, 1048576).
-define(KEYS, [guardian_hold_max, guardian_hold_max_bytes, guardian_hold_max_per_agent,
               guardian_hold_ttl_ms, guardian_hold_peer_divisor]).

%% Run Fun with a fresh table whose bounds come from Env (a proplist of the
%% application keys); every other bound is its default.
with_store(Env, Fun) ->
    %% No memory limit known: the byte default is the fixed 256 MiB, whatever box this
    %% runs on.
    with_store(Env, fun() -> undefined end, Fun).

%% As with_store/2 with the memory limit the table sees given by MemFun. The lowest valid
%% byte budget is lowered to 1 MiB (the test seam of ensure_table/2), so a test can fill a
%% small budget and the whole-frame bound to 64 MiB; with_production_store/3 keeps the real
%% 8 MiB minimum and the real 128 KiB + 4 KiB frame bound.
with_store(Env, MemFun, Fun) ->
    %% the whole-frame bound is lifted too, so these tests can hold frames of any size
    with_store(Env, MemFun, #{min_max_bytes => ?MIB, max_frame_bytes => 64 * ?MIB,
                              min_max_per_agent => 16}, Fun).

with_production_store(Env, MemFun, Fun) ->
    with_store(Env, MemFun, #{}, Fun).

with_store(Env, MemFun, Options, Fun) ->
    ok = yuzu_gw_guardian_store:delete_table(),
    [application:set_env(yuzu_gw, K, V) || {K, V} <- Env],
    ok = yuzu_gw_guardian_store:ensure_table(MemFun, Options),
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
    case Bytes - Overhead =< 65536 of
        true ->
            #{plugin => <<"__guard__">>, payload => binary:copy(<<0>>, Bytes - Overhead)};
        false ->
            %% a payload over 128 KiB is refused as too_large, so a large frame keeps a
            %% 64 KiB payload and carries the rest in `output', which the store counts too
            Overhead2 = erlang:external_size(#{plugin => <<"__guard__">>, payload => <<>>,
                                               output => <<>>}),
            #{plugin => <<"__guard__">>, payload => binary:copy(<<0>>, 65536),
              output => binary:copy(<<0>>, Bytes - Overhead2 - 65536)}
    end.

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
    with_production_store([{guardian_hold_max, 2000}, {guardian_hold_max_bytes, 100 * ?MIB},
                {guardian_hold_max_per_agent, 400}, {guardian_hold_ttl_ms, 30000}], fun() -> undefined end, fun() ->
        ?assertEqual(#{max => 2000, max_bytes => 100 * ?MIB, max_per_agent => 400,
                       ttl_ms => 30000}, yuzu_gw_guardian_store:limits())
    end).

values_outside_the_valid_range_fall_back_to_the_default_test() ->
    %% FLIPPED (#10803): a byte budget or a per-agent cap BELOW its minimum is
    %% raised to that minimum (see the clamp tests), no longer replaced by the default: 8 MiB less
    %% one byte is 8 MiB and a cap of 383 is 384. The other two keys still fall back to theirs.
    with_production_store([{guardian_hold_max, 999}, {guardian_hold_max_bytes, 8 * ?MIB - 1},
                {guardian_hold_max_per_agent, 383}, {guardian_hold_ttl_ms, 600001}], fun() -> undefined end, fun() ->
        ?assertEqual(#{max => 250000, max_bytes => 8 * ?MIB, max_per_agent => 384,
                       ttl_ms => 600000}, yuzu_gw_guardian_store:limits())
    end),
    with_production_store([{guardian_hold_max, 1000001}, {guardian_hold_max_bytes, 1073741825},
                {guardian_hold_max_per_agent, 10001}, {guardian_hold_ttl_ms, 9999}], fun() -> undefined end, fun() ->
        ?assertEqual(#{max => 250000, max_bytes => 268435456, max_per_agent => 512,
                       ttl_ms => 600000}, yuzu_gw_guardian_store:limits())
    end).

the_range_ends_are_accepted_test() ->
    with_production_store([{guardian_hold_max, 1000}, {guardian_hold_max_bytes, 8 * ?MIB},
                {guardian_hold_max_per_agent, 384}, {guardian_hold_ttl_ms, 10000}], fun() -> undefined end, fun() ->
        ?assertEqual(#{max => 1000, max_bytes => 8 * ?MIB, max_per_agent => 384,
                       ttl_ms => 10000}, yuzu_gw_guardian_store:limits())
    end),
    with_production_store([{guardian_hold_max, 1000000}, {guardian_hold_max_bytes, 1073741824},
                {guardian_hold_max_per_agent, 10000}, {guardian_hold_ttl_ms, 600000}], fun() -> undefined end, fun() ->
        ?assertEqual(#{max => 1000000, max_bytes => 1073741824, max_per_agent => 10000,
                       ttl_ms => 600000}, yuzu_gw_guardian_store:limits())
    end).

ensure_table_is_idempotent_test() ->
    with_store([], fun() ->
        Seq = admit_ok(a, frame(1)),
        ok = yuzu_gw_guardian_store:ensure_table(),
        ?assertEqual([Seq], [maps:get(seq, E) || E <- yuzu_gw_guardian_store:scan()])
    end).

%% #10803 (the "sessions without a peer key" gauge, sec8-4's residual made visible). A
%% session whose peer has no bucket (the placeholder a trusted proxy leaves when it gave no usable
%% claim, or text that is not an address) is not bound by the per-address share, and the operator
%% should be able to see how many of those there are. The admission notes its own process; the
%% count reads the table, ignores a process that is gone and forgets it, so it cannot drift high
%% when a session is killed. Bounded peers, a switched-off bound and a second frame of one session
%% change nothing.
peerless_sessions_are_counted_by_the_live_process_test() ->
    with_store([], fun() ->
        Admit = fun(Peer) ->
                    Test = self(),
                    Pid = spawn(fun() ->
                                    {ok, _} = yuzu_gw_guardian_store:admit(a, frame(1),
                                                                         #{session => <<"s">>, peer => Peer}, 0),
                                    {ok, _} = yuzu_gw_guardian_store:admit(a, frame(2),
                                                                         #{session => <<"s">>, peer => Peer}, 0),
                                    Test ! {admitted, self()},
                                    receive stop -> ok end
                                end),
                    receive {admitted, Pid} -> Pid after 5000 -> erlang:error(no_admit) end
                end,
        ?assertEqual(#{placeholder => 0, unparsed => 0}, yuzu_gw_guardian_store:peerless_count()),
        P1 = Admit(<<"unknown">>),
        P2 = Admit(<<"unknown">>),
        P3 = Admit(<<"not an address">>),
        _Bounded = Admit(<<"10.0.0.1">>),
        _Bounded6 = Admit(<<"2001:db8::1">>),
        ?assertEqual(#{placeholder => 2, unparsed => 1}, yuzu_gw_guardian_store:peerless_count()),
        %% a process that ends is not counted, and its row is gone (nothing to drift)
        MRef = monitor(process, P1),
        P1 ! stop,
        receive {'DOWN', MRef, process, P1, _} -> ok after 5000 -> erlang:error(no_down) end,
        ?assertEqual(#{placeholder => 1, unparsed => 1}, yuzu_gw_guardian_store:peerless_count()),
        ?assertEqual([], ets:lookup(yuzu_gw_guardian_hold, {peerless, P1})),
        [P ! stop || P <- [P2, P3]]
    end),
    %% the bound switched off: nobody is "without a bucket", the share is not in force
    with_store([{guardian_hold_peer_divisor, 1}], fun() ->
        {ok, _} = yuzu_gw_guardian_store:admit(a, frame(1), #{session => <<"s">>, peer => <<"unknown">>}, 0),
        ?assertEqual(#{placeholder => 0, unparsed => 0}, yuzu_gw_guardian_store:peerless_count())
    end),
    %% no table: zero, never a crash
    ?assertEqual(#{placeholder => 0, unparsed => 0}, yuzu_gw_guardian_store:peerless_count()).

%% #10803 (sec-4, erl-5): the index the restart rebuild reads. Every entry in admission
%% order, each with only what the rebuild needs (seq, agent, attempts, in_flight, session, peer, and
%% the admission time the recovery stamps replay activity from) and never the frame or its size; the
%% values are scan/0's, entry for entry.
scan_index_is_scan_without_the_frames_test() ->
    with_store([], fun() ->
        S1 = admit_ok(a, frame(1)),
        {ok, S2} = yuzu_gw_guardian_store:admit(b, frame(2), #{session => <<"s-b">>, peer => <<"10.0.0.2">>}, 5),
        S3 = admit_ok(a, frame(3)),
        _ = yuzu_gw_guardian_store:take(S2),
        _ = yuzu_gw_guardian_store:release(S3, 4),
        Index = yuzu_gw_guardian_store:scan_index(),
        ?assertEqual([S1, S2, S3], [maps:get(seq, E) || E <- Index]),
        [?assertEqual([admitted_ms, agent, attempts, in_flight, peer, seq, session], lists:sort(maps:keys(E)))
         || E <- Index],
        ?assertEqual([maps:with([seq, agent, attempts, in_flight, session, peer, admitted_ms], E)
                      || E <- yuzu_gw_guardian_store:scan()], Index),
        ?assertMatch([_, #{session := <<"s-b">>, peer := <<"10.0.0.2">>, in_flight := true},
                      #{attempts := 4, in_flight := false}], Index)
    end),
    %% no table: nothing, as scan/0 (the caller is a restart that may find none)
    ?assertEqual([], try yuzu_gw_guardian_store:scan_index() catch error:badarg -> [] end).

%% #10803: the heartbeat buffer's success stamp. "Never" is its own value, not 0
%% (a monotonic reading is usually negative, so 0 would read as a recent success), the stamp only
%% moves forward, it survives ensure_table/0 being called again, and without a table it is
%% harmless (the buffer must never crash on it).
the_upstream_health_stamp_test() ->
    with_store([], fun() ->
        ?assertEqual(undefined, yuzu_gw_guardian_store:upstream_ok_ms()),
        ok = yuzu_gw_guardian_store:note_upstream_ok(-5000),
        ?assertEqual(-5000, yuzu_gw_guardian_store:upstream_ok_ms()),
        ok = yuzu_gw_guardian_store:note_upstream_ok(-9000),
        ?assertEqual(-5000, yuzu_gw_guardian_store:upstream_ok_ms()),
        ok = yuzu_gw_guardian_store:note_upstream_ok(7),
        ok = yuzu_gw_guardian_store:ensure_table(),
        ?assertEqual(7, yuzu_gw_guardian_store:upstream_ok_ms())
    end),
    ok = yuzu_gw_guardian_store:delete_table(),
    ?assertEqual(undefined, yuzu_gw_guardian_store:upstream_ok_ms()),
    ?assertEqual(ok, yuzu_gw_guardian_store:note_upstream_ok(1)),
    ?assertEqual(undefined, yuzu_gw_guardian_store:upstream_ok_ms()).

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
                        admitted_ms => 42, attempts => 0, in_flight => false,
                        session => undefined, peer => undefined}],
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
    %% on a 1 MiB budget (the test seam) an agent's share is the whole budget, so the
    %% agent bound names the refusal first
    with_store([{guardian_hold_max_bytes, 1048576}], fun() ->
        ?assertEqual({error, agent_full},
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

%%--------------------------------------------------------------------
%% #11101: frames of an agent that keeps a copy (`output' = `ack1') may take only half of the
%% node's and a peer's bounds
%%--------------------------------------------------------------------

marked(N) -> (frame(N))#{output => <<"ack1">>}.

%% A marked frame whose whole external size is exactly Bytes (up to 64 KiB of payload).
marked_of_size(Bytes) ->
    Empty = #{plugin => <<"__guard__">>, output => <<"ack1">>, payload => <<>>},
    Empty#{payload := binary:copy(<<0>>, Bytes - erlang:external_size(Empty))}.

admit_peer(Agent, Frame, Peer) ->
    yuzu_gw_guardian_store:admit(Agent, Frame, #{peer => Peer}, 0).

marked_frames_take_half_the_node_entry_cap_test() ->
    with_store([{guardian_hold_max, 1000}, {guardian_hold_max_per_agent, 10000}], fun() ->
        [admit_ok(N rem 10, marked(N)) || N <- lists:seq(1, 500)],
        ?assertEqual({error, queue_full}, yuzu_gw_guardian_store:admit(0, marked(0), 0)),
        %% a binary-keyed decode of the same frame is marked too
        ?assertEqual({error, queue_full},
                     yuzu_gw_guardian_store:admit(0, (frame(0))#{<<"output">> => <<"ack1">>}, 0)),
        ?assertEqual(0, yuzu_gw_guardian_store:agent_count(99)),
        [admit_ok(99, frame(N)) || N <- lists:seq(1, 500)],
        ?assertEqual({error, queue_full}, yuzu_gw_guardian_store:admit(99, frame(0), 0))
    end).

marked_frames_take_half_the_node_byte_budget_test() ->
    with_store([{guardian_hold_max_bytes, 1048576}], fun() ->
        [admit_ok(A, marked_of_size(65536)) || A <- lists:seq(1, 8)],
        ?assertEqual({error, bytes_full},
                     yuzu_gw_guardian_store:admit(9, marked_of_size(65536), 0)),
        ?assertEqual(#{count => 8, bytes => 524288}, yuzu_gw_guardian_store:counts()),
        ?assertMatch({ok, _}, yuzu_gw_guardian_store:admit(9, frame(1), 0))
    end).

marked_frames_take_half_a_peers_entry_share_test() ->
    with_store([{guardian_hold_max, 8000}, {guardian_hold_max_per_agent, 10000}], fun() ->
        P = <<"203.0.113.7">>,
        [{ok, _} = admit_peer(N rem 10, marked(N), P) || N <- lists:seq(1, 1000)],
        ?assertEqual({error, peer_full}, admit_peer(0, marked(0), P)),
        ?assertMatch({ok, _}, admit_peer(0, frame(0), P)),
        ?assertMatch({ok, _}, admit_peer(0, marked(0), <<"198.51.100.9">>))
    end).

%% At the smallest bounds a peer's share is two tails, so marked frames get exactly one tail
%% (384 entries, 768 KiB) of it: halved once, never twice.
one_full_marked_tail_still_fits_a_peer_test() ->
    with_store([{guardian_hold_max, 1000}, {guardian_hold_max_per_agent, 10000}], fun() ->
        P = <<"203.0.113.7">>,
        [{ok, _} = admit_peer(a, marked(N), P) || N <- lists:seq(1, 384)],
        ?assertEqual({error, peer_full}, admit_peer(a, marked(0), P))
    end),
    with_store([{guardian_hold_max, 1000}, {guardian_hold_max_bytes, 4 * ?MIB}], fun() ->
        P = <<"203.0.113.7">>,
        [{ok, _} = admit_peer(a, marked_of_size(16384), P) || _ <- lists:seq(1, 48)],
        ?assertEqual({error, peer_full}, admit_peer(a, marked_of_size(16384), P))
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
        ?assertEqual({error, agent_full},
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

%%--------------------------------------------------------------------
%% Per-agent byte share (sec-1 fairness)
%%--------------------------------------------------------------------

agent_byte_share_is_derived_test() ->
    MiB = 1048576,
    %% 1/16 of the budget, never below 1 MiB (the lowest valid budget, 8 MiB, would give
    %% 512 KiB, four maximum-size frames, so the 1 MiB floor decides up to 16 MiB)
    ?assertEqual(16 * MiB, yuzu_gw_guardian_store:agent_bytes_limit(256 * MiB)),
    ?assertEqual(5 * MiB, yuzu_gw_guardian_store:agent_bytes_limit(80 * MiB)),
    ?assertEqual(1 * MiB, yuzu_gw_guardian_store:agent_bytes_limit(8 * MiB)),
    ?assertEqual(2 * MiB, yuzu_gw_guardian_store:agent_bytes_limit(32 * MiB)),
    ?assertEqual(1 * MiB, yuzu_gw_guardian_store:agent_bytes_limit(16 * MiB)),
    ?assertEqual(1 * MiB, yuzu_gw_guardian_store:agent_bytes_limit(1 * MiB)),
    ?assertEqual(64 * MiB, yuzu_gw_guardian_store:agent_bytes_limit(1024 * MiB)).

one_agent_cannot_take_the_byte_budget_test() ->
    MiB = 1048576,
    with_store([{guardian_hold_max_bytes, 100 * MiB}], fun() ->
        Share = yuzu_gw_guardian_store:agent_bytes_limit(100 * MiB),
        Big = frame_of_size(MiB),
        Fit = Share div fb(Big),
        Seqs = [admit_ok(<<"hog">>, Big) || _ <- lists:seq(1, Fit)],
        Before = yuzu_gw_guardian_store:counts(),
        ?assertEqual({error, agent_full}, yuzu_gw_guardian_store:admit(<<"hog">>, Big, 0)),
        %% a refusal leaves every counter and every entry as it found them
        ?assertEqual(Before, yuzu_gw_guardian_store:counts()),
        ?assertEqual(Fit, yuzu_gw_guardian_store:agent_count(<<"hog">>)),
        ?assertEqual(Fit * fb(Big), yuzu_gw_guardian_store:agent_bytes(<<"hog">>)),
        ?assertEqual(Seqs, [maps:get(seq, E) || E <- yuzu_gw_guardian_store:scan()]),
        %% another agent still has room, then the hog's share frees as its entries go
        _ = admit_ok(<<"other">>, Big),
        ok = yuzu_gw_guardian_store:delete(hd(Seqs)),
        _ = admit_ok(<<"hog">>, Big),
        [ok = yuzu_gw_guardian_store:delete(S) || S <- tl(Seqs)],
        ?assertEqual(fb(Big), yuzu_gw_guardian_store:agent_bytes(<<"hog">>))
    end).

a_frame_over_the_share_is_refused_as_agent_full_and_leaves_no_row_test() ->
    %% budget 1 MiB (the test seam): the share is 1 MiB, so a 4 MiB frame is over it
    with_store([{guardian_hold_max_bytes, 1048576}], fun() ->
        ?assertEqual({error, agent_full},
                     yuzu_gw_guardian_store:admit(<<"a">>, frame_of_size(4194304), 0)),
        ?assertEqual(0, yuzu_gw_guardian_store:agent_count(<<"a">>)),
        ?assertEqual(0, yuzu_gw_guardian_store:agent_bytes(<<"a">>))
    end).

agent_row_is_gone_when_the_agent_holds_nothing_test() ->
    with_store([], fun() ->
        S = admit_ok(<<"a">>, frame(1)),
        ?assertEqual([{{agent, <<"a">>}, 1, fb(frame(1))}], ets:lookup(yuzu_gw_guardian_hold, {agent, <<"a">>})),
        ok = yuzu_gw_guardian_store:delete(S),
        ?assertEqual([], ets:lookup(yuzu_gw_guardian_hold, {agent, <<"a">>}))
    end).

%%--------------------------------------------------------------------
%% Concurrent admission (qe-3)
%%--------------------------------------------------------------------

%% Offer Per frames from each of N processes (Agent(I) names process I's agent) and
%% return {Accepted, Refused}: lists of Result per offer.
offer_concurrently(N, Per, AgentOf, FrameOf) ->
    Parent = self(),
    Pids = [spawn_link(fun() ->
                Rs = [yuzu_gw_guardian_store:admit(AgentOf(I), FrameOf(I, J), 0)
                      || J <- lists:seq(1, Per)],
                Parent ! {done, self(), Rs}
            end) || I <- lists:seq(1, N)],
    lists:append([receive {done, P, Rs} -> Rs after 30000 -> error(timeout) end || P <- Pids]).

assert_balanced_totals(Results, Reason) ->
    Accepted = [S || {ok, S} <- Results],
    Refused = [R || {error, R} <- Results],
    ?assertEqual(length(Results), length(Accepted) + length(Refused)),
    ?assert(lists:all(fun(R) -> R =:= Reason end, Refused)),
    %% every accepted entry is held once, and the totals are exactly theirs
    Held = yuzu_gw_guardian_store:scan(),
    ?assertEqual(lists:sort(Accepted), lists:sort([maps:get(seq, E) || E <- Held])),
    ?assertEqual(length(Accepted), maps:get(count, yuzu_gw_guardian_store:counts())),
    ?assertEqual(lists:sum([maps:get(bytes, E) || E <- Held]),
                 maps:get(bytes, yuzu_gw_guardian_store:counts())),
    Accepted.

concurrent_admitters_at_the_node_byte_cap_test() ->
    with_store([{guardian_hold_max_bytes, 1048576}], fun() ->
        Frame = frame_of_size(100 * 1024),
        Results = offer_concurrently(20, 10, fun(I) -> {agent, I} end, fun(_, _) -> Frame end),
        Accepted = assert_balanced_totals(Results, bytes_full),
        ?assert(length(Accepted) >= 1),
        ?assert(maps:get(bytes, yuzu_gw_guardian_store:counts()) =< 1048576),
        ?assert(length(Accepted) * fb(Frame) =< 1048576)
    end).

concurrent_admitters_at_the_node_entry_cap_test() ->
    with_store([{guardian_hold_max, 1000}], fun() ->
        Results = offer_concurrently(20, 100, fun(I) -> {agent, I} end,
                                     fun(I, J) -> frame(I * 1000 + J) end),
        Accepted = assert_balanced_totals(Results, queue_full),
        ?assert(length(Accepted) =< 1000),
        ?assert(length(Accepted) >= 900)
    end).

concurrent_admitters_at_the_per_agent_entry_cap_test() ->
    with_store([{guardian_hold_max_per_agent, 16}], fun() ->
        Results = offer_concurrently(8, 10, fun(_) -> same end,
                                     fun(I, J) -> frame(I * 100 + J) end),
        Accepted = assert_balanced_totals(Results, agent_full),
        ?assert(length(Accepted) =< 16),
        ?assert(length(Accepted) >= 1),
        ?assertEqual(length(Accepted), yuzu_gw_guardian_store:agent_count(same))
    end).

concurrent_admitters_at_the_per_agent_byte_cap_test() ->
    MiB = 1048576,
    with_store([{guardian_hold_max_bytes, 100 * MiB}], fun() ->
        Share = yuzu_gw_guardian_store:agent_bytes_limit(100 * MiB),
        Frame = frame_of_size(MiB),
        Results = offer_concurrently(8, 4, fun(_) -> same end, fun(_, _) -> Frame end),
        Accepted = assert_balanced_totals(Results, agent_full),
        ?assert(length(Accepted) >= 1),
        ?assert(yuzu_gw_guardian_store:agent_bytes(same) =< Share),
        ?assertEqual(length(Accepted) * fb(Frame), yuzu_gw_guardian_store:agent_bytes(same))
    end).

concurrent_admit_and_delete_leave_no_agent_row_test() ->
    with_store([], fun() ->
        Results = offer_concurrently(8, 20, fun(I) -> {agent, I rem 2} end,
                                     fun(I, J) -> frame(I * 100 + J) end),
        [ok = yuzu_gw_guardian_store:delete(S) || {ok, S} <- Results],
        ?assertEqual(#{count => 0, bytes => 0}, yuzu_gw_guardian_store:counts()),
        ?assertEqual([], [R || {{agent, _}, _, _} = R <- ets:tab2list(yuzu_gw_guardian_hold)])
    end).

%%--------------------------------------------------------------------
%% The byte default follows the memory limit (sre-2)
%%--------------------------------------------------------------------

default_byte_budget_for_a_memory_limit_test() ->
    MiB = 1048576,
    ?assertEqual(256 * MiB, yuzu_gw_guardian_store:default_max_bytes(undefined)),
    ?assertEqual(256 * MiB, yuzu_gw_guardian_store:default_max_bytes(64 * 1024 * MiB)),
    %% 0.15 of 1 GiB is below 256 MiB
    ?assertEqual(trunc(1024 * MiB * 0.15), yuzu_gw_guardian_store:default_max_bytes(1024 * MiB)),
    %% 0.15 of 1700 MiB is 255 MiB; of 1800 MiB, 270 MiB, so 256 MiB
    ?assertEqual(trunc(1700 * MiB * 0.15), yuzu_gw_guardian_store:default_max_bytes(1700 * MiB)),
    ?assertEqual(256 * MiB, yuzu_gw_guardian_store:default_max_bytes(1800 * MiB)),
    %% never below the range floor of the key: 8 MiB (0.15 of 53 MiB is 7.95 MiB)
    ?assertEqual(8 * MiB, yuzu_gw_guardian_store:default_max_bytes(MiB)),
    ?assertEqual(8 * MiB, yuzu_gw_guardian_store:default_max_bytes(0)),
    ?assertEqual(8 * MiB, yuzu_gw_guardian_store:default_max_bytes(53 * MiB)),
    ?assertEqual(trunc(600 * MiB * 0.15), yuzu_gw_guardian_store:default_max_bytes(600 * MiB)).

table_without_a_known_memory_limit_keeps_256_mib_test() ->
    with_store([], fun() -> undefined end, fun() ->
        ?assertEqual(268435456, maps:get(max_bytes, yuzu_gw_guardian_store:limits()))
    end),
    %% a limit that cannot be read is no limit
    with_store([], fun() -> error(boom) end, fun() ->
        ?assertEqual(268435456, maps:get(max_bytes, yuzu_gw_guardian_store:limits()))
    end).

table_with_a_small_memory_limit_is_clamped_test() ->
    MiB = 1048576,
    with_store([], fun() -> 1024 * MiB end, fun() ->
        ?assertEqual(trunc(1024 * MiB * 0.15), maps:get(max_bytes, yuzu_gw_guardian_store:limits()))
    end),
    %% a roomy host is not clamped
    with_store([], fun() -> 32 * 1024 * MiB end, fun() ->
        ?assertEqual(256 * MiB, maps:get(max_bytes, yuzu_gw_guardian_store:limits()))
    end).

%% qe8-1: production's ensure_table/0 reads the shedder's own memory source
%% (yuzu_gw_memory_shedder:system_memory_bytes/0), not a fixed value: every test above
%% passes its own MemFun, so a change of that one argument would otherwise go unseen
%% (on a roomy box the clamp is invisible).
ensure_table_reads_the_shedders_memory_source_test() ->
    MiB = 1048576,
    ok = yuzu_gw_guardian_store:delete_table(),
    [application:unset_env(yuzu_gw, K) || K <- ?KEYS],
    ok = meck:new(yuzu_gw_memory_shedder, [passthrough, no_link]),
    try
        ok = meck:expect(yuzu_gw_memory_shedder, system_memory_bytes, fun() -> 1024 * MiB end),
        ok = yuzu_gw_guardian_store:ensure_table(),
        ?assertEqual(trunc(1024 * MiB * 0.15),
                     maps:get(max_bytes, yuzu_gw_guardian_store:limits())),
        ?assert(meck:called(yuzu_gw_memory_shedder, system_memory_bytes, [])),
        %% and a limit that is not known leaves the 256 MiB default
        ok = yuzu_gw_guardian_store:delete_table(),
        ok = meck:expect(yuzu_gw_memory_shedder, system_memory_bytes, fun() -> undefined end),
        ok = yuzu_gw_guardian_store:ensure_table(),
        ?assertEqual(256 * MiB, maps:get(max_bytes, yuzu_gw_guardian_store:limits()))
    after
        catch meck:unload(yuzu_gw_memory_shedder),
        yuzu_gw_guardian_store:delete_table(),
        [application:unset_env(yuzu_gw, K) || K <- ?KEYS]
    end.

an_explicit_byte_budget_is_never_clamped_test() ->
    MiB = 1048576,
    with_store([{guardian_hold_max_bytes, 200 * MiB}], fun() -> 512 * MiB end, fun() ->
        ?assertEqual(200 * MiB, maps:get(max_bytes, yuzu_gw_guardian_store:limits()))
    end),
    %% an explicit value of exactly the default is explicit too
    with_store([{guardian_hold_max_bytes, 256 * MiB}], fun() -> 512 * MiB end, fun() ->
        ?assertEqual(256 * MiB, maps:get(max_bytes, yuzu_gw_guardian_store:limits()))
    end).

%% FLIPPED (#10803): the invalid value used here was 12, a positive integer below
%% the minimum, which now takes the minimum (8 MiB), not the clamped default. A value that is not a
%% positive integer at all still falls back to the clamped default.
an_invalid_byte_budget_falls_back_to_the_clamped_default_test() ->
    MiB = 1048576,
    with_production_store([{guardian_hold_max_bytes, <<"12">>}], fun() -> 1024 * MiB end, fun() ->
        ?assertEqual(trunc(1024 * MiB * 0.15), maps:get(max_bytes, yuzu_gw_guardian_store:limits()))
    end),
    with_production_store([{guardian_hold_max_bytes, 12}], fun() -> 1024 * MiB end, fun() ->
        ?assertEqual(8 * MiB, maps:get(max_bytes, yuzu_gw_guardian_store:limits()))
    end).

%%--------------------------------------------------------------------
%% The 8 MiB floor of the byte budget and its clamp warning
%%--------------------------------------------------------------------

%% 0.15 of a 32 MiB limit is 4.8 MiB, below the 8 MiB minimum: the budget is 8 MiB and a
%% WARNING (not the info line of an ordinary clamp) says why. A value the operator sets
%% below 8 MiB is raised to the minimum (an_explicit_budget_below_the_minimum_is_raised_to_it_test).
a_limit_that_clamps_below_the_minimum_gives_8_mib_and_a_warning_test() ->
    MiB = 1048576,
    Seen = capture_logs(fun() ->
        with_production_store([], fun() -> 32 * MiB end, fun() ->
            ?assertEqual(8 * MiB, maps:get(max_bytes, yuzu_gw_guardian_store:limits()))
        end)
    end),
    ?assertMatch([_], [M || {warning, M} <- Seen, string:find(M, "byte minimum") =/= nomatch]),
    ?assertEqual([], [M || {info, M} <- Seen, string:find(M, "clamped to") =/= nomatch]),
    ?assertEqual(8 * MiB, yuzu_gw_guardian_store:default_max_bytes(32 * MiB)),
    ?assertEqual(8 * MiB, yuzu_gw_guardian_store:default_max_bytes(0)),
    %% a clamp that stays above the minimum is the ordinary info line, no warning
    Seen2 = capture_logs(fun() ->
        with_production_store([], fun() -> 1024 * MiB end, fun() ->
            ?assertEqual(trunc(1024 * MiB * 0.15), maps:get(max_bytes, yuzu_gw_guardian_store:limits()))
        end)
    end),
    ?assertEqual([], [M || {warning, M} <- Seen2, string:find(M, "byte minimum") =/= nomatch]),
    ?assertMatch([_], [M || {info, M} <- Seen2, string:find(M, "clamped to") =/= nomatch]),
    %% an explicit value below the minimum is raised to the minimum (row 10, arch-3)
    with_production_store([{guardian_hold_max_bytes, 8 * MiB - 1}], fun() -> 32 * MiB end, fun() ->
        ?assertEqual(8 * MiB, maps:get(max_bytes, yuzu_gw_guardian_store:limits()))
    end),
    %% an explicit value of 8 MiB or more is honoured as given, whatever the memory limit
    with_production_store([{guardian_hold_max_bytes, 8 * MiB}], fun() -> 32 * MiB end, fun() ->
        ?assertEqual(8 * MiB, maps:get(max_bytes, yuzu_gw_guardian_store:limits()))
    end),
    with_production_store([{guardian_hold_max_bytes, 20 * MiB}], fun() -> 64 * MiB end, fun() ->
        ?assertEqual(20 * MiB, maps:get(max_bytes, yuzu_gw_guardian_store:limits()))
    end).

%% #10803 (arch-3). An explicit byte budget below the 8 MiB minimum is RAISED to it, with a
%% warning that names the key, the value and the minimum, on any memory limit: it no longer falls
%% back to the default (256 MiB, or 0.15 of the memory), which was up to 32 times what the operator
%% asked for. A value that is not a positive integer is no "low" value and keeps the generic refusal
%% and the default. The minimum itself and values above it are honoured as given.
an_explicit_budget_below_the_minimum_is_raised_to_it_test() ->
    MiB = 1048576,
    [begin
         Lines = capture_logs(fun() ->
             with_production_store([{guardian_hold_max_bytes, Low}], Mem, fun() ->
                 ?assertEqual(8 * MiB, maps:get(max_bytes, yuzu_gw_guardian_store:limits()))
             end)
         end),
         ?assertMatch([_], [T || {warning, T} <- Lines,
                                 string:find(T, "guardian_hold_max_bytes") =/= nomatch,
                                 string:find(T, integer_to_list(Low)) =/= nomatch,
                                 string:find(T, "using 8388608") =/= nomatch])
     end || Low <- [1, MiB, 4 * MiB, 8 * MiB - 1],
            Mem <- [fun() -> undefined end, fun() -> 1024 * MiB end, fun() -> 32 * MiB end]],
    [with_production_store([{guardian_hold_max_bytes, Bad}], fun() -> undefined end, fun() ->
         ?assertEqual(268435456, maps:get(max_bytes, yuzu_gw_guardian_store:limits()))
     end) || Bad <- [0, -1, <<"1">>, 1.0e6, 1073741825]],
    with_production_store([{guardian_hold_max_bytes, 8 * MiB}], fun() -> undefined end, fun() ->
        ?assertEqual(8 * MiB, maps:get(max_bytes, yuzu_gw_guardian_store:limits()))
    end).

%% Run Fun with a logger handler that forwards each event's level and text to this process,
%% and return the {Level, Text} list in order.
capture_logs(Fun) ->
    Id = yuzu_gw_store_tests_capture,
    ok = logger:add_handler(Id, ?MODULE, #{config => #{pid => self()}, level => all}),
    Old = logger:get_primary_config(),
    ok = logger:set_primary_config(level, all),
    try Fun()
    after
        logger:remove_handler(Id),
        logger:set_primary_config(maps:get(level, Old))
    end,
    drain_logs([]).

drain_logs(Acc) ->
    receive {captured_log, L, T} -> drain_logs([{L, T} | Acc])
    after 0 -> lists:reverse(Acc)
    end.

%% logger handler callback
log(#{level := Level, msg := Msg, meta := _}, #{config := #{pid := Pid}}) ->
    Text = case Msg of
               {string, S}    -> lists:flatten(io_lib:format("~ts", [S]));
               {Format, Args} -> lists:flatten(io_lib:format(Format, Args));
               _              -> ""
           end,
    Pid ! {captured_log, Level, Text},
    ok.

%%--------------------------------------------------------------------
%% The 128 KiB payload cap (too_large)
%%--------------------------------------------------------------------

%% A frame with a payload of exactly 128 KiB is admitted; one byte more is refused as
%% too_large, before anything is reserved: no counter, no agent row, no entry.
payload_cap_is_exactly_128_kib_test() ->
    ?assertEqual(131072, yuzu_gw_guardian_store:max_payload_bytes()),
    with_store([], fun() ->
        Under = #{plugin => <<"__guard__">>, action => <<"event">>,
                  payload => binary:copy(<<0>>, 131072)},
        Over = Under#{payload := binary:copy(<<0>>, 131073)},
        admit_ok(a, Under),
        Before = yuzu_gw_guardian_store:counts(),
        ?assertEqual({error, too_large}, yuzu_gw_guardian_store:admit(b, Over, 0)),
        ?assertEqual(Before, yuzu_gw_guardian_store:counts()),
        ?assertEqual([], ets:lookup(yuzu_gw_guardian_hold, {agent, b})),
        ?assertEqual(1, length(yuzu_gw_guardian_store:scan())),
        %% the binary-key spelling of a decoded frame is measured the same way
        ?assertEqual({error, too_large},
                     yuzu_gw_guardian_store:admit(b, #{<<"payload">> => binary:copy(<<0>>, 131073)}, 0)),
        {ok, _} = yuzu_gw_guardian_store:admit(b, #{<<"payload">> => binary:copy(<<0>>, 131072)}, 0)
    end).

%% The whole report is capped (owner ruling 2026-12-16): the payload alone is not the only
%% bulk an agent controls, so a frame whose ENCODED size, every field included, is over 128 KiB
%% plus the 4 KiB allowance is too_large whatever its payload. At the bound it is admitted.
whole_frame_cap_covers_every_field_test() ->
    Max = yuzu_gw_guardian_store:max_frame_bytes(),
    ?assertEqual(131072 + 4096, Max),
    with_production_store([], fun() -> undefined end, fun() ->
        admit_ok(a, frame_of_size(Max)),
        ?assertEqual({error, too_large}, yuzu_gw_guardian_store:admit(b, frame_of_size(Max + 1), 0)),
        %% a small payload with the bulk in `output', or in `error', or with no binary payload
        Small = #{plugin => <<"__guard__">>, payload => <<1>>},
        [?assertEqual({error, too_large}, yuzu_gw_guardian_store:admit(b, F, 0))
         || F <- [Small#{output => binary:copy(<<0>>, 200000)},
                  Small#{error => #{code => <<"x">>, message => binary:copy(<<0>>, 200000)}},
                  #{plugin => <<"__guard__">>, payload => not_binary,
                    output => binary:copy(<<0>>, 4194304)}]],
        ?assertEqual([], ets:lookup(yuzu_gw_guardian_hold, {agent, b})),
        ?assertEqual(1, length(yuzu_gw_guardian_store:scan()))
    end).

%% The test seam lifts only the whole-frame bound (the payload cap stays), and delete_table/0
%% takes the replacement away.
the_test_seam_lifts_only_the_whole_frame_bound_test() ->
    with_store([], fun() ->
        admit_ok(a, #{plugin => <<"__guard__">>, payload => <<1>>,
                      output => binary:copy(<<0>>, 600000)}),
        ?assertEqual({error, too_large},
                     yuzu_gw_guardian_store:admit(a, #{payload => binary:copy(<<0>>, 131073)}, 0))
    end),
    with_production_store([], fun() -> undefined end, fun() ->
        ?assertEqual({error, too_large},
                     yuzu_gw_guardian_store:admit(a, #{payload => <<1>>,
                                                       output => binary:copy(<<0>>, 600000)}, 0))
    end).

%%--------------------------------------------------------------------
%% Owed rows (#10803)
%%--------------------------------------------------------------------

-define(MIN_MS, 60000).
-define(EPISODE_MS, 1200000).
-define(IDLE_MS, 1800000).

owed_state_of(Agent) ->
    case yuzu_gw_guardian_store:owed(Agent) of
        none -> none;
        #{state := S} -> S
    end.

%% The count of rows in state `owed' as the table has them, read the slow way.
owed_rows_counted() ->
    length([x || {{owed, _}, S, _, _, _, _, _, _, _, _, _, _, _, _, _, _} <-
                     ets:tab2list(yuzu_gw_guardian_hold), S =:= owed orelse S =:= asked]).

%% The round with id gwg-test-ask ends clean (done) at Now.
settle(Agent, Now) ->
    yuzu_gw_guardian_store:done(Agent, <<"gwg-test-ask">>, Now, <<"gwg-h">>).

%% A mark creates a row that is ready at once, generation 1; a second mark of a row that
%% is already owed only raises its generation; deleting the row as read removes it, and a
%% second delete of it finds nothing.
mark_creates_a_row_and_a_second_mark_raises_the_generation_test() ->
    with_store([], fun() ->
        ?assertEqual(none, yuzu_gw_guardian_store:owed(a)),
        ok = yuzu_gw_guardian_store:mark_owed(a, 1000),
        ?assertEqual(#{agent => a, state => owed, session => undefined, peer => undefined,
                       gen => 1, since_ms => 1000, rounds => 0, not_before_ms => 1000,
                       hold_id => undefined, hold_ms => undefined, hold_acked => false,
                       ask_id => undefined, ask_ms => undefined, ask_gen => undefined,
                       unanswered => 0, last_round_ms => undefined},
                     yuzu_gw_guardian_store:owed(a)),
        ?assertEqual(1, yuzu_gw_guardian_store:owed_count()),
        ok = yuzu_gw_guardian_store:mark_owed(a, 5000),
        ?assertMatch(#{since_ms := 1000, not_before_ms := 1000, gen := 2},
                     yuzu_gw_guardian_store:owed(a)),
        ?assertEqual(1, yuzu_gw_guardian_store:owed_count()),
        Row = yuzu_gw_guardian_store:owed(a),
        ?assertEqual(true, yuzu_gw_guardian_store:delete_owed(Row)),
        ?assertEqual(false, yuzu_gw_guardian_store:delete_owed(Row)),
        ?assertEqual(none, yuzu_gw_guardian_store:owed(a)),
        ?assertEqual(0, yuzu_gw_guardian_store:owed_count())
    end).

%% An owed row is in the table's key space but is never a held entry, an agent total or
%% the meta row: every read of the entries and the totals is as it was.
owed_rows_are_invisible_to_the_entry_reads_test() ->
    with_store([], fun() ->
        S = admit_ok(a, frame(1)),
        ok = yuzu_gw_guardian_store:mark_owed(a, 10),
        ok = yuzu_gw_guardian_store:mark_owed(b, 10),
        ?assertEqual([S], [maps:get(seq, E) || E <- yuzu_gw_guardian_store:scan()]),
        ?assertMatch({S, a, _, false}, yuzu_gw_guardian_store:oldest()),
        ?assertMatch({S, a, _, false}, yuzu_gw_guardian_store:oldest_idle()),
        ?assertEqual(1, maps:get(count, yuzu_gw_guardian_store:counts())),
        ?assertEqual(1, yuzu_gw_guardian_store:agent_count(a)),
        ?assertEqual(0, yuzu_gw_guardian_store:agent_count(b)),
        ok = yuzu_gw_guardian_store:delete(S),
        ?assertEqual(none, yuzu_gw_guardian_store:oldest()),
        ?assertEqual(none, yuzu_gw_guardian_store:oldest_idle()),
        ?assertEqual([], yuzu_gw_guardian_store:scan()),
        ?assertEqual(2, yuzu_gw_guardian_store:owed_count())
    end).

%% The backoff arithmetic: 30 s * 2^Rounds, capped at 10 minutes (#10803; it was 30,
%% which sits on the OwedTooLong threshold; the shift is bounded, so a huge Rounds is the cap and
%% not a huge integer). It climbs at every round up to the cap.
backoff_arithmetic_test() ->
    B = fun yuzu_gw_guardian_store:backoff_ms/1,
    ?assertEqual([30000, 60000, 120000, 240000, 480000, 600000, 600000, 600000],
                 [B(R) || R <- lists:seq(0, 7)]),
    ?assertEqual(600000, B(100000)),
    Climb = [B(R) || R <- lists:seq(0, 5)],
    ?assertEqual(Climb, lists:usort(Climb)),
    ?assertEqual(length(Climb), length(lists:usort(Climb))).

%% A round that ended (`done', clean) leaves a `settled' row; a new give-up within 20 minutes
%% of the round is in the same episode: Rounds + 1, held back by the backoff of the NEW
%% Rounds, SinceMs kept, the generation raised. After 20 minutes it is a new episode.
remark_within_the_episode_grows_the_backoff_test() ->
    with_store([], fun() ->
        ok = yuzu_gw_guardian_store:mark_owed(a, 0),
        {ok, _} = yuzu_gw_guardian_store:ask(a, <<"gwg-test-ask">>, 1000),
        ?assertEqual(1, yuzu_gw_guardian_store:owed_count()),
        {ok, #{state := settled}} = settle(a, 2000),
        %% settled rows are not owed
        ?assertEqual(0, yuzu_gw_guardian_store:owed_count()),
        %% given up again 5 s after the round: round 1
        ok = yuzu_gw_guardian_store:mark_owed(a, 6000),
        ?assertMatch(#{state := owed, since_ms := 0, rounds := 1, not_before_ms := 6000 + 60000,
                       gen := 2, last_round_ms := 1000, ask_id := undefined, ask_ms := undefined},
                     yuzu_gw_guardian_store:owed(a)),
        ?assertEqual(1, yuzu_gw_guardian_store:owed_count()),
        %% asked again, settled, and marked again: round 2, 120 s
        {ok, _} = yuzu_gw_guardian_store:ask(a, <<"gwg-test-ask">>, 70000),
        {ok, #{state := settled}} = settle(a, 71000),
        ok = yuzu_gw_guardian_store:mark_owed(a, 80000),
        ?assertMatch(#{rounds := 2, not_before_ms := 80000 + 120000, since_ms := 0, gen := 3},
                     yuzu_gw_guardian_store:owed(a)),
        %% the 20 minute boundary: exactly 20 minutes after the round is the same episode
        {ok, _} = yuzu_gw_guardian_store:ask(a, <<"gwg-test-ask">>, 1000000),
        {ok, #{state := settled}} = settle(a, 1000001),
        ok = yuzu_gw_guardian_store:mark_owed(a, 1000000 + ?EPISODE_MS),
        ?assertMatch(#{rounds := 3, not_before_ms := _}, yuzu_gw_guardian_store:owed(a)),
        ?assertEqual(1000000 + ?EPISODE_MS + 240000,
                     maps:get(not_before_ms, yuzu_gw_guardian_store:owed(a)))
    end).

remark_after_the_episode_is_a_new_one_test() ->
    with_store([], fun() ->
        ok = yuzu_gw_guardian_store:mark_owed(a, 0),
        {ok, _} = yuzu_gw_guardian_store:ask(a, <<"gwg-test-ask">>, 1000),
        {ok, #{state := settled}} = settle(a, 1500),
        ok = yuzu_gw_guardian_store:mark_owed(a, 2000),
        ?assertMatch(#{rounds := 1}, yuzu_gw_guardian_store:owed(a)),
        {ok, _} = yuzu_gw_guardian_store:ask(a, <<"gwg-test-ask">>, 100000),
        {ok, #{state := settled}} = settle(a, 100500),
        %% one millisecond past 20 minutes: Rounds 0, ready at once, a new SinceMs
        Late = 100000 + ?EPISODE_MS + 1,
        ok = yuzu_gw_guardian_store:mark_owed(a, Late),
        ?assertMatch(#{state := owed, since_ms := Late, rounds := 0, not_before_ms := Late,
                       last_round_ms := 100000, gen := 3},
                     yuzu_gw_guardian_store:owed(a)),
        ?assertEqual(1, yuzu_gw_guardian_store:owed_count())
    end).

%% FLIPPED (UP-22, #10803): a give-up while the round is out used to put the row back
%% to `owed' and drop its reservation; now it only raises Gen. The round stays asked, the
%% reservation stays, and `done' then finds Gen moved on: the round was not clean.
a_mark_during_a_round_only_raises_the_generation_test() ->
    with_store([], fun() ->
        ok = yuzu_gw_guardian_store:mark_owed(a, 0),
        {ok, #{ask_gen := 1}} = yuzu_gw_guardian_store:ask(a, <<"gwg-r1">>, 1000),
        ok = yuzu_gw_guardian_store:mark_owed(a, 2000),
        ?assertMatch(#{state := asked, gen := 2, ask_gen := 1, ask_id := <<"gwg-r1">>,
                       rounds := 0, last_round_ms := 1000},
                     yuzu_gw_guardian_store:owed(a)),
        ?assertEqual(1, yuzu_gw_guardian_store:asked_count()),
        ?assertEqual(1, yuzu_gw_guardian_store:owed_count()),
        %% done: Gen (2) is not the Gen asked at (1): owed again, Rounds + 1, backoff, a hold
        ?assertMatch({ok, #{state := owed, rounds := 1, gen := 2, not_before_ms := 5000 + 60000,
                            hold_id := <<"gwg-h1">>, hold_acked := false, unanswered := 0,
                            ask_id := undefined}},
                     yuzu_gw_guardian_store:done(a, <<"gwg-r1">>, 5000, <<"gwg-h1">>)),
        ?assertEqual(0, yuzu_gw_guardian_store:asked_count())
    end).

%% The verdicts on a round, each by the ask's own id (#10803): a clean `done'
%% settles it; a reply to another id, to a round that is over, or for no row changes nothing.
done_settles_a_clean_round_by_its_id_test() ->
    with_store([], fun() ->
        ?assertEqual(gone, yuzu_gw_guardian_store:done(a, <<"gwg-r1">>, 1, <<"gwg-h">>)),
        ok = yuzu_gw_guardian_store:mark_owed(a, 0),
        %% not asked yet
        ?assertEqual(skip, yuzu_gw_guardian_store:done(a, <<"gwg-r1">>, 1, <<"gwg-h">>)),
        {ok, _} = yuzu_gw_guardian_store:ask(a, <<"gwg-r1">>, 100),
        ?assertEqual(skip, yuzu_gw_guardian_store:done(a, <<"gwg-r0">>, 200, <<"gwg-h">>)),
        ?assertMatch({ok, #{state := settled, unanswered := 0, ask_id := undefined, rounds := 0}},
                     yuzu_gw_guardian_store:done(a, <<"gwg-r1">>, 200, <<"gwg-h">>)),
        %% a second `done' for the same round changes nothing
        ?assertEqual(skip, yuzu_gw_guardian_store:done(a, <<"gwg-r1">>, 300, <<"gwg-h">>)),
        ?assertEqual(0, yuzu_gw_guardian_store:owed_count()),
        ?assertEqual(0, yuzu_gw_guardian_store:asked_count())
    end).

release_ask_returns_the_row_to_owed_by_id_test() ->
    with_store([], fun() ->
        ?assertEqual(gone, yuzu_gw_guardian_store:release_ask(a, <<"gwg-r1">>, 5)),
        ok = yuzu_gw_guardian_store:mark_owed(a, 0),
        ?assertEqual(skip, yuzu_gw_guardian_store:release_ask(a, <<"gwg-r1">>, 5)),
        {ok, _} = yuzu_gw_guardian_store:ask(a, <<"gwg-r1">>, 100),
        ?assertEqual(skip, yuzu_gw_guardian_store:release_ask(a, <<"gwg-other">>, 5)),
        %% busy: not before now + 30 s; Rounds and Unanswered are untouched
        ?assertMatch({ok, #{state := owed, not_before_ms := 30200, rounds := 0, unanswered := 0,
                            ask_id := undefined, ask_ms := undefined, last_round_ms := 100}},
                     yuzu_gw_guardian_store:release_ask(a, <<"gwg-r1">>, 30200)),
        ?assertEqual(0, yuzu_gw_guardian_store:asked_count()),
        %% `undefined' leaves the stamp as it was
        {ok, _} = yuzu_gw_guardian_store:ask(a, <<"gwg-r2">>, 40000),
        ?assertMatch({ok, #{state := owed, not_before_ms := 30200}},
                     yuzu_gw_guardian_store:release_ask(a, <<"gwg-r2">>, undefined))
    end).

%% Row 8: a timed-out round goes back to owed with Unanswered + 1, a backoff of 30 s * 2^U
%% (U as it was) but at most 5 minutes, and a hold on the row; the row is never deleted. The
%% swap is of exactly the row read.
ask_timeout_climbs_and_is_capped_test() ->
    with_store([], fun() ->
        ok = yuzu_gw_guardian_store:mark_owed(a, 0),
        Round = fun(At) ->
                    {ok, _} = yuzu_gw_guardian_store:ask(a, <<"gwg-r">>, At),
                    yuzu_gw_guardian_store:owed(a)
                end,
        Backoffs = lists:map(fun(I) ->
                                 At = I * 1000000,
                                 Row = Round(At),
                                 {ok, #{state := owed, unanswered := U, hold_id := <<"gwg-h">>,
                                        hold_acked := false, not_before_ms := NB}} =
                                     yuzu_gw_guardian_store:ask_timeout(Row, At + 60000, <<"gwg-h">>),
                                 {U, NB - (At + 60000)}
                             end, lists:seq(1, 6)),
        ?assertEqual([{1, 30000}, {2, 60000}, {3, 120000}, {4, 240000}, {5, 300000}, {6, 300000}],
                     Backoffs),
        ?assertEqual(1, yuzu_gw_guardian_store:unanswered_count()),
        %% a row that moved since the read is left alone
        Stale = Round(9000000),
        ok = yuzu_gw_guardian_store:mark_owed(a, 9000010),
        ?assertEqual(stale, yuzu_gw_guardian_store:ask_timeout(Stale, 9060000, <<"gwg-h2">>)),
        ?assertMatch(#{state := asked, gen := 2}, yuzu_gw_guardian_store:owed(a))
    end).

%% Row 7: a failure reply ends all asking for the session: any state becomes `no_custody';
%% it is counted apart, it is not owed, it is not ready, and nothing sweeps it. A give-up
%% after that changes nothing.
no_custody_stops_the_asking_test() ->
    with_store([], fun() ->
        ?assertEqual(gone, yuzu_gw_guardian_store:no_custody(a)),
        [ok = yuzu_gw_guardian_store:mark_owed(A, 0) || A <- [a, b, c]],
        {ok, _} = yuzu_gw_guardian_store:ask(b, <<"gwg-r">>, 10),
        {ok, _} = yuzu_gw_guardian_store:ask(c, <<"gwg-test-ask">>, 10),
        {ok, #{state := settled}} = settle(c, 20),
        [?assertMatch({ok, #{state := no_custody, ask_id := undefined}},
                      yuzu_gw_guardian_store:no_custody(A)) || A <- [a, b, c]],
        ?assertEqual(skip, yuzu_gw_guardian_store:no_custody(a)),
        ?assertEqual(3, yuzu_gw_guardian_store:no_custody_count()),
        ?assertEqual(0, yuzu_gw_guardian_store:owed_count()),
        ?assertEqual(0, yuzu_gw_guardian_store:asked_count()),
        ?assertEqual([], yuzu_gw_guardian_store:owed_ready(1000000, 10)),
        ?assertEqual(0, yuzu_gw_guardian_store:sweep_owed(100 * ?IDLE_MS)),
        Before = yuzu_gw_guardian_store:owed(a),
        ok = yuzu_gw_guardian_store:mark_owed(a, 5000),
        ?assertEqual(Before, yuzu_gw_guardian_store:owed(a))
    end).

%% R1 (sec2-1): the reply form is ONE swap fenced by the signal's id and the session: only the
%% row's current hold id or ask id, for the row's own session (an unknown side matches), and
%% never a row that already is `no_custody'.
no_custody_for_a_reply_is_fenced_by_id_and_session_test() ->
    with_store([], fun() ->
        S = yuzu_gw_guardian_store,
        O = #{session => <<"s1">>, peer => <<"p">>, from => session},
        {ok, created, _} = S:mark(a, O, 0, <<"gwg-hold-1">>),
        ?assertEqual(gone, S:no_custody(zz, <<"gwg-hold-1">>, <<"s1">>)),
        %% an id the row does not name, one the row has replaced, a session that is not the row's
        ?assertEqual(skip, S:no_custody(a, <<"gwg-other">>, <<"s1">>)),
        ?assertEqual(skip, S:no_custody(a, <<"gwg-hold-1">>, <<"s2">>)),
        ?assertMatch(#{state := owed}, S:owed(a)),
        {ok, _} = S:stamp_hold(S:owed(a), <<"gwg-hold-2">>, 5),
        ?assertEqual(skip, S:no_custody(a, <<"gwg-hold-1">>, <<"s1">>)),
        ?assertMatch(#{state := owed}, S:owed(a)),
        %% the current hold id, and an unknown session on either side
        ?assertMatch({ok, #{state := no_custody}}, S:no_custody(a, <<"gwg-hold-2">>, <<"s1">>)),
        ?assertEqual(skip, S:no_custody(a, <<"gwg-hold-2">>, <<"s1">>)),
        %% an asked row answers to its ask id, and still to its (older) hold id
        {ok, created, _} = S:mark(b, O, 0, <<"gwg-hold-b">>),
        {ok, _} = S:ask(b, <<"gwg-ask-b">>, 10),
        ?assertEqual(skip, S:no_custody(b, <<"gwg-nope">>, <<"s1">>)),
        ?assertMatch({ok, #{state := no_custody, ask_id := undefined}},
                     S:no_custody(b, <<"gwg-ask-b">>, <<"s1">>)),
        {ok, created, _} = S:mark(c, O#{session := undefined}, 0, <<"gwg-hold-c">>),
        ?assertMatch({ok, #{state := no_custody}}, S:no_custody(c, <<"gwg-hold-c">>, <<"s9">>)),
        {ok, created, _} = S:mark(d, O, 0, <<"gwg-hold-d">>),
        ?assertMatch({ok, #{state := no_custody}}, S:no_custody(d, <<"gwg-hold-d">>, undefined))
    end).

%% COD-R01: a row that names no session (adopt_row/3 made it) and then proves, by a no-copy reply of
%% session s1, that s1 keeps no copy, is s1's from then on. Left sessionless it matched every later
%% session's give-up (same_session/2) and outlived s1's end (only a row that names the ending
%% session is deleted), so a later session was told "keeps no custody" of an agent that never said so.
no_custody_reply_binds_a_sessionless_row_to_the_proving_session_test() ->
    with_store([], fun() ->
        S = yuzu_gw_guardian_store,
        None = #{session => undefined, peer => <<"p">>, from => session},
        {ok, created, _} = S:mark(a, None, 0, <<"gwg-hold-a">>),
        ?assertMatch({ok, #{state := no_custody, session := <<"s1">>}},
                     S:no_custody(a, <<"gwg-hold-a">>, <<"s1">>)),
        ?assertMatch(#{state := no_custody, session := <<"s1">>}, S:owed(a)),
        %% the proving session's own give-up keeps no custody ...
        ?assertMatch({ok, no_custody, none}, S:mark(a, #{session => <<"s1">>}, 5, undefined)),
        %% ... another session's is another session's to decide (the registry does, owe_other_session/5)
        ?assertMatch({ok, other_session, #{state := no_custody, session := <<"s1">>}},
                     S:mark(a, #{session => <<"s2">>}, 5, undefined)),
        Stale = S:owed(a),
        {ok, replaced, _} = S:replace_row(Stale, #{session => <<"s2">>}, 9, <<"gwg-h2">>),
        ?assertMatch(#{state := owed, session := <<"s2">>}, S:owed(a)),
        %% an asked sessionless row is bound the same way
        {ok, created, _} = S:mark(b, None, 0, <<"gwg-hold-b">>),
        {ok, _} = S:ask(b, <<"gwg-ask-b">>, 10),
        ?assertMatch({ok, #{state := no_custody, session := <<"s1">>}},
                     S:no_custody(b, <<"gwg-ask-b">>, <<"s1">>)),
        %% a row that already names its session keeps it; a proof from a session with no id binds nothing
        {ok, created, _} = S:mark(c, #{session => <<"s9">>}, 0, <<"gwg-hold-c">>),
        ?assertMatch({ok, #{state := no_custody, session := <<"s9">>}},
                     S:no_custody(c, <<"gwg-hold-c">>, undefined)),
        {ok, created, _} = S:mark(d, None, 0, <<"gwg-hold-d">>),
        ?assertMatch({ok, #{state := no_custody, session := undefined}},
                     S:no_custody(d, <<"gwg-hold-d">>, undefined))
    end).

%% R2: `infinity' reads every ready row (the tick walks them until its room is spent), and the
%% no_custody rows can be read for the absence pass as exactly the rows they are.
owed_ready_has_no_window_and_no_custody_rows_are_readable_test() ->
    with_store([], fun() ->
        S = yuzu_gw_guardian_store,
        [ok = S:mark_owed(list_to_binary("a" ++ integer_to_list(I)), I) || I <- lists:seq(1, 450)],
        ?assertEqual(200, length(S:owed_ready(1000, 200))),
        ?assertEqual(450, length(S:owed_ready(1000, infinity))),
        ?assertEqual(<<"a1">>, hd(S:owed_ready(1000, infinity))),
        ?assertEqual(0, length(S:owed_ready(1000, 0))),
        ?assertEqual([], S:no_custody_rows()),
        {ok, _} = S:no_custody(<<"a7">>),
        [{<<"a7">>, #{state := no_custody, agent := <<"a7">>} = Row}] = S:no_custody_rows(),
        ?assertEqual(449, length(S:owed_ready(1000, infinity))),
        ?assertEqual(449, length(S:owed_rows())),
        %% a give-up leaves a no_custody row as it is, so the row as read is the row deleted, once
        ok = S:mark_owed(<<"a7">>, 2000),
        ?assert(S:delete_owed(Row)),
        ?assertNot(S:delete_owed(Row)),
        ?assertEqual(none, S:owed(<<"a7">>)),
        ?assertEqual([], S:no_custody_rows())
    end).

%% FLIPPED (#10803, UP-18): a delivered report no longer resets Rounds. The reset let a
%% partial admission pin the backoff at its first step (a frame of the agent got through in every
%% round, so every round started again at 60 s), which is what eight replays in a few minutes
%% needed. `note_delivered/2' is gone; Rounds is forgotten only when a settled row is swept, and
%% the backoff of the unclean rounds strictly climbs to its cap.
the_rounds_are_not_reset_by_a_delivery_test() ->
    {module, yuzu_gw_guardian_store} = code:ensure_loaded(yuzu_gw_guardian_store),
    ?assertNot(erlang:function_exported(yuzu_gw_guardian_store, note_delivered, 2)),
    with_store([], fun() ->
        ok = yuzu_gw_guardian_store:mark_owed(a, 0),
        Round = fun(N, Now) ->
                    Id = <<"gwg-r", (integer_to_binary(N))/binary>>,
                    {ok, _} = yuzu_gw_guardian_store:ask(a, Id, Now),
                    ok = yuzu_gw_guardian_store:mark_owed(a, Now + 1),
                    {ok, #{rounds := N, not_before_ms := NB}} =
                        yuzu_gw_guardian_store:done(a, Id, Now + 2, <<"gwg-h">>),
                    NB - (Now + 2)
                end,
        Deltas = [Round(N, N * 1000000) || N <- lists:seq(1, 7)],
        ?assertEqual([60000, 120000, 240000, 480000, 600000, 600000, 600000], Deltas),
        ?assertMatch(#{rounds := 7, state := owed}, yuzu_gw_guardian_store:owed(a))
    end).

%% CH-20 (#10803; UP-18, hp-5), FLIPPED by row 10 (arch-3): a per-agent cap below the replay
%% tail cannot be used (a replay round could never be admitted whole), and it is RAISED to the tail,
%% 384, not replaced by the default 512: the same rule as the byte budget's 8 MiB floor. The log
%% line names the key, the value, the tail and what is used. 384 itself and the top of the range are
%% accepted as given.
the_per_agent_cap_below_the_replay_tail_is_raised_to_it_at_start_test() ->
    [begin
         Lines = capture_logs(fun() ->
             with_production_store([{guardian_hold_max_per_agent, Cap}], fun() -> undefined end, fun() ->
                 ?assertEqual(384, maps:get(max_per_agent, yuzu_gw_guardian_store:limits()))
             end)
         end),
         Mine = [T || {warning, T} <- Lines,
                      string:find(T, "guardian_hold_max_per_agent") =/= nomatch,
                      string:find(T, integer_to_list(Cap)) =/= nomatch,
                      string:find(T, "384") =/= nomatch,
                      string:find(T, "using 384") =/= nomatch],
         ?assertMatch([_], Mine)
     end || Cap <- [1, 16, 100, 383]],
    [with_production_store([{guardian_hold_max_per_agent, Cap}], fun() -> undefined end, fun() ->
         ?assertEqual(Cap, maps:get(max_per_agent, yuzu_gw_guardian_store:limits()))
     end) || Cap <- [384, 512, 10000]],
    %% not a positive integer below the minimum: not a "low" value, the generic refusal and the default
    [with_production_store([{guardian_hold_max_per_agent, Bad}], fun() -> undefined end, fun() ->
         ?assertEqual(512, maps:get(max_per_agent, yuzu_gw_guardian_store:limits()))
     end) || Bad <- [0, -5, <<"100">>, 100.0, 10001]],
    %% unset: the default, with no warning
    Quiet = capture_logs(fun() ->
        with_production_store([], fun() -> undefined end, fun() -> ok end)
    end),
    ?assertEqual([], [T || {warning, T} <- Quiet,
                           string:find(T, "guardian_hold_max_per_agent") =/= nomatch]),
    with_production_store([], fun() -> undefined end, fun() ->
        ?assertEqual(512, maps:get(max_per_agent, yuzu_gw_guardian_store:limits()))
    end).

%% CH-20, the other half: at the lowest accepted cap a whole tail is admitted, so one replay
%% round can complete; one more is refused as `agent_full'.
a_whole_tail_fits_at_the_lowest_cap_test() ->
    with_production_store([{guardian_hold_max_per_agent, 384}], fun() -> undefined end, fun() ->
        [{ok, _} = yuzu_gw_guardian_store:admit(a, frame(N), 0) || N <- lists:seq(1, 384)],
        ?assertEqual({error, agent_full}, yuzu_gw_guardian_store:admit(a, frame(385), 0)),
        ?assertEqual(384, yuzu_gw_guardian_store:agent_count(a))
    end).

%% ask asks an owed agent once: the row becomes `asked' stamped with the round time, the id
%% and the generation it was asked at, and counted as owed AND as holding a reservation; a
%% row that is not owed is skipped, none is gone.
ask_moves_one_state_and_the_counts_test() ->
    with_store([], fun() ->
        ?assertEqual(gone, yuzu_gw_guardian_store:ask(a, <<"gwg-test-ask">>, 1)),
        ok = yuzu_gw_guardian_store:mark_owed(a, 0),
        ok = yuzu_gw_guardian_store:mark_owed(b, 0),
        ?assertEqual(2, yuzu_gw_guardian_store:owed_count()),
        ?assertEqual(0, yuzu_gw_guardian_store:asked_count()),
        ?assertMatch({ok, #{state := asked, ask_ms := 100, ask_gen := 1, last_round_ms := 100,
                            ask_id := <<"gwg-test-ask">>, hold_acked := false}},
                     yuzu_gw_guardian_store:ask(a, <<"gwg-test-ask">>, 100)),
        ?assertEqual(skip, yuzu_gw_guardian_store:ask(a, <<"gwg-other">>, 200)),
        ?assertEqual(asked, owed_state_of(a)),
        ?assertEqual(100, maps:get(last_round_ms, yuzu_gw_guardian_store:owed(a))),
        ?assertEqual(2, yuzu_gw_guardian_store:owed_count()),
        ?assertEqual(1, yuzu_gw_guardian_store:asked_count()),
        true = yuzu_gw_guardian_store:delete_owed(yuzu_gw_guardian_store:owed(a)),
        ?assertEqual(1, yuzu_gw_guardian_store:owed_count()),
        ?assertEqual(0, yuzu_gw_guardian_store:asked_count()),
        true = yuzu_gw_guardian_store:delete_owed(yuzu_gw_guardian_store:owed(b)),
        ?assertEqual(0, yuzu_gw_guardian_store:owed_count())
    end).

%% The gauges' counts, read from the rows: the agents that are `owed' or `asked', the ones
%% three rounds without an answer, and the ones that keep no copy; the age is of the oldest
%% of the first kind, whichever state it is in.
the_counts_are_read_from_the_rows_test() ->
    with_store([], fun() ->
        [ok = yuzu_gw_guardian_store:mark_owed(A, T) || {A, T} <- [{a, 10}, {b, 20}, {c, 5}, {d, 40}]],
        {ok, _} = yuzu_gw_guardian_store:ask(c, <<"gwg-test-ask">>, 50),
        ?assertEqual(4, yuzu_gw_guardian_store:owed_count()),
        ?assertEqual(5, yuzu_gw_guardian_store:owed_oldest_ms()),
        %% d: three timed-out rounds
        lists:foreach(fun(I) ->
                          {ok, _} = yuzu_gw_guardian_store:ask(d, <<"gwg-r">>, 100 + I),
                          {ok, _} = yuzu_gw_guardian_store:ask_timeout(yuzu_gw_guardian_store:owed(d),
                                                                       200 + I, <<"gwg-h">>)
                      end, [1, 2, 3]),
        ?assertEqual(1, yuzu_gw_guardian_store:unanswered_count()),
        {ok, _} = yuzu_gw_guardian_store:no_custody(a),
        ?assertEqual(1, yuzu_gw_guardian_store:no_custody_count()),
        ?assertEqual(3, yuzu_gw_guardian_store:owed_count()),
        ?assertEqual(5, yuzu_gw_guardian_store:owed_oldest_ms()),
        {ok, #{state := settled}} = settle(c, 300),
        ?assertEqual(20, yuzu_gw_guardian_store:owed_oldest_ms())
    end).

%% Ready: state owed and past NotBeforeMs, the longest owed first, at most Limit. An asked
%% row is not ready: it holds the round it is in.
owed_ready_is_oldest_first_and_honours_the_backoff_test() ->
    with_store([], fun() ->
        [ok = yuzu_gw_guardian_store:mark_owed(A, T) || {A, T} <- [{c, 30}, {a, 10}, {b, 20}, {d, 40}]],
        %% d is held back: asked, marked again, then its round ends unclean: its NotBeforeMs is
        %% in the future
        {ok, _} = yuzu_gw_guardian_store:ask(d, <<"gwg-test-ask">>, 41),
        ok = yuzu_gw_guardian_store:mark_owed(d, 42),
        {ok, #{state := owed}} = yuzu_gw_guardian_store:done(d, <<"gwg-test-ask">>, 42, <<"gwg-h">>),
        %% e was asked and is not ready until its round ends
        ok = yuzu_gw_guardian_store:mark_owed(e, 5),
        {ok, _} = yuzu_gw_guardian_store:ask(e, <<"gwg-test-ask">>, 6),
        ?assertEqual([a, b, c], yuzu_gw_guardian_store:owed_ready(100, 10)),
        ?assertEqual([a, b], yuzu_gw_guardian_store:owed_ready(100, 2)),
        ?assertEqual([], yuzu_gw_guardian_store:owed_ready(100, 0)),
        ?assertEqual([a, b, c, d], yuzu_gw_guardian_store:owed_ready(42 + ?MIN_MS, 10)),
        ?assertEqual(5, yuzu_gw_guardian_store:owed_oldest_ms()),
        true = yuzu_gw_guardian_store:delete_owed(yuzu_gw_guardian_store:owed(e)),
        ?assertEqual(10, yuzu_gw_guardian_store:owed_oldest_ms()),
        true = yuzu_gw_guardian_store:delete_owed(yuzu_gw_guardian_store:owed(a)),
        ?assertEqual(20, yuzu_gw_guardian_store:owed_oldest_ms()),
        [true = yuzu_gw_guardian_store:delete_owed(yuzu_gw_guardian_store:owed(A)) || A <- [b, c, d]],
        ?assertEqual(undefined, yuzu_gw_guardian_store:owed_oldest_ms())
    end).

%% FLIPPED (UP-17, UP-22; #10803): the sweep deletes a SETTLED row whose last round is
%% 30 minutes old, nothing else. An asked row, which holds a reservation, is never swept
%% however old (its timeout is the tick's: it returns to owed); neither is an owed row or a
%% row that keeps no copy.
sweep_deletes_only_idle_settled_rows_test() ->
    with_store([], fun() ->
        ok = yuzu_gw_guardian_store:mark_owed(idle, 0),
        {ok, _} = yuzu_gw_guardian_store:ask(idle, <<"gwg-test-ask">>, 0),
        {ok, #{state := settled}} = settle(idle, 1),
        ok = yuzu_gw_guardian_store:mark_owed(later, 0),
        {ok, _} = yuzu_gw_guardian_store:ask(later, <<"gwg-test-ask">>, 1000000),
        {ok, #{state := settled}} = settle(later, 1000001),
        ok = yuzu_gw_guardian_store:mark_owed(asked, 0),
        {ok, _} = yuzu_gw_guardian_store:ask(asked, <<"gwg-test-ask">>, 0),
        ok = yuzu_gw_guardian_store:mark_owed(owed, 0),
        ok = yuzu_gw_guardian_store:mark_owed(keeps_none, 0),
        {ok, _} = yuzu_gw_guardian_store:no_custody(keeps_none),
        ?assertEqual(0, yuzu_gw_guardian_store:sweep_owed(?IDLE_MS - 1)),
        ?assertEqual(1, yuzu_gw_guardian_store:sweep_owed(?IDLE_MS)),
        ?assertEqual(none, yuzu_gw_guardian_store:owed(idle)),
        ?assertEqual(settled, owed_state_of(later)),
        ?assertEqual(asked, owed_state_of(asked)),
        ?assertEqual(owed, owed_state_of(owed)),
        ?assertEqual(no_custody, owed_state_of(keeps_none)),
        ?assertEqual(0, yuzu_gw_guardian_store:sweep_owed(1000000 + ?IDLE_MS - 1)),
        ?assertEqual(1, yuzu_gw_guardian_store:sweep_owed(1000000 + ?IDLE_MS)),
        ?assertEqual(none, yuzu_gw_guardian_store:owed(later)),
        ?assertEqual(asked, owed_state_of(asked)),
        ?assertEqual(owed, owed_state_of(owed)),
        ?assertEqual(2, yuzu_gw_guardian_store:owed_count()),
        ?assertEqual(0, yuzu_gw_guardian_store:sweep_owed(100 * ?IDLE_MS))
    end).

%% Many processes marking the same asked rows at once: every row stays asked with its
%% reservation and exactly the generations the marks add (a swap that lost a race would
%% count one twice), and the counts (read from the rows) are exact.
concurrent_remarks_count_each_row_once_test() ->
    with_store([], fun() ->
        Agents = lists:seq(1, 50),
        [begin ok = yuzu_gw_guardian_store:mark_owed(A, 0),
               {ok, _} = yuzu_gw_guardian_store:ask(A, <<"gwg-test-ask">>, 1) end || A <- Agents],
        ?assertEqual(50, yuzu_gw_guardian_store:asked_count()),
        Parent = self(),
        Pids = [spawn_link(fun() ->
                    [ok = yuzu_gw_guardian_store:mark_owed(A, 100) || A <- Agents],
                    Parent ! {done, self()}
                end) || _ <- lists:seq(1, 16)],
        [receive {done, P} -> ok after 30000 -> error(timeout) end || P <- Pids],
        ?assertEqual(50, yuzu_gw_guardian_store:owed_count()),
        ?assertEqual(50, yuzu_gw_guardian_store:asked_count()),
        ?assertEqual(50, owed_rows_counted()),
        %% every one of the 16 marks raised the generation, and none touched the round
        ?assertEqual([{0, 17, asked, 1}], lists:usort([{maps:get(rounds, R), maps:get(gen, R),
                                                         maps:get(state, R), maps:get(ask_gen, R)}
                                                        || A <- Agents,
                                                           R <- [yuzu_gw_guardian_store:owed(A)]]))
    end).

%% Marks, asks, verdicts and deletes interleaved over shared agents: whatever the order, the
%% counts end equal to the rows (they are read from them).
concurrent_churn_leaves_the_count_exact_test() ->
    with_store([], fun() ->
        Parent = self(),
        Pids = [spawn_link(fun() ->
                    rand:seed(exsss, {I, I * 7, I * 13}),
                    [begin
                         A = rand:uniform(20),
                         case rand:uniform(7) of
                             1 -> yuzu_gw_guardian_store:mark_owed(A, rand:uniform(100000));
                             2 -> yuzu_gw_guardian_store:ask(A, <<"gwg-test-ask">>, rand:uniform(100000));
                             3 -> yuzu_gw_guardian_store:release_ask(A, <<"gwg-test-ask">>, undefined);
                             4 -> yuzu_gw_guardian_store:done(A, <<"gwg-test-ask">>, rand:uniform(100000),
                                                              <<"gwg-h">>);
                             5 -> yuzu_gw_guardian_store:ask_timeout(yuzu_gw_guardian_store:owed(A),
                                                                     rand:uniform(100000), <<"gwg-h">>);
                             6 -> yuzu_gw_guardian_store:no_custody(A);
                             7 -> yuzu_gw_guardian_store:delete_owed(yuzu_gw_guardian_store:owed(A))
                         end
                     end || _ <- lists:seq(1, 2000)],
                    Parent ! {done, self()}
                end) || I <- lists:seq(1, 8)],
        [receive {done, P} -> ok after 30000 -> error(timeout) end || P <- Pids],
        ?assertEqual(owed_rows_counted(), yuzu_gw_guardian_store:owed_count()),
        ?assertEqual(length([x || {{owed, _}, asked, _, _, _, _, _, _, _, _, _, _, _, _, _, _} <-
                                      ets:tab2list(yuzu_gw_guardian_hold)]),
                     yuzu_gw_guardian_store:asked_count())
    end).

%% With no table every owed call is harmless: nothing can be owed, nothing crashes.
owed_calls_without_a_table_are_harmless_test() ->
    ok = yuzu_gw_guardian_store:delete_table(),
    ?assertEqual(ok, yuzu_gw_guardian_store:mark_owed(a, 1)),
    ?assertEqual(gone, yuzu_gw_guardian_store:ask(a, <<"gwg-test-ask">>, 1)),
    ?assertEqual(false, yuzu_gw_guardian_store:delete_owed(none)),
    ?assertEqual(gone, yuzu_gw_guardian_store:done(a, <<"gwg-r">>, 1, <<"gwg-h">>)),
    ?assertEqual(gone, yuzu_gw_guardian_store:release_ask(a, <<"gwg-r">>, 1)),
    ?assertEqual(gone, yuzu_gw_guardian_store:no_custody(a)),
    ?assertEqual([], yuzu_gw_guardian_store:owed_rows()),
    ?assertEqual([], yuzu_gw_guardian_store:asked_rows()),
    ?assertEqual(0, yuzu_gw_guardian_store:last_seq()),
    ?assertEqual(none, yuzu_gw_guardian_store:owed(a)),
    ?assertEqual([0, 0, 0, 0], [yuzu_gw_guardian_store:owed_count(),
                                yuzu_gw_guardian_store:asked_count(),
                                yuzu_gw_guardian_store:unanswered_count(),
                                yuzu_gw_guardian_store:no_custody_count()]),
    ?assertEqual(undefined, yuzu_gw_guardian_store:owed_oldest_ms()),
    ?assertEqual([], yuzu_gw_guardian_store:owed_ready(1, 10)),
    ?assertEqual(0, yuzu_gw_guardian_store:sweep_owed(1)).

%% The reads the signal tick uses: the owed rows with their agents, the asked rows, and the
%% latest sequence number.
signal_tick_reads_test() ->
    with_store([], fun() ->
        ?assertEqual([], yuzu_gw_guardian_store:owed_rows()),
        [ok = yuzu_gw_guardian_store:mark_owed(A, 0) || A <- [a, b, c, d]],
        {ok, _} = yuzu_gw_guardian_store:ask(c, <<"gwg-test-ask">>, 777),
        ?assertEqual([a, b, d], lists:sort([A || {A, _} <- yuzu_gw_guardian_store:owed_rows()])),
        %% a row as read is deleted by itself, and only while it is as read
        {a, RowA} = lists:keyfind(a, 1, yuzu_gw_guardian_store:owed_rows()),
        ok = yuzu_gw_guardian_store:mark_owed(a, 5),
        ?assertEqual(false, yuzu_gw_guardian_store:delete_owed(RowA)),
        {b, RowB} = lists:keyfind(b, 1, yuzu_gw_guardian_store:owed_rows()),
        ?assertEqual(true, yuzu_gw_guardian_store:delete_owed(RowB)),
        ?assertMatch([{c, #{state := asked, last_round_ms := 777}}],
                     yuzu_gw_guardian_store:asked_rows()),
        Before = yuzu_gw_guardian_store:last_seq(),
        {ok, Seq} = yuzu_gw_guardian_store:admit(a, #{payload => <<1>>}, 0),
        ?assertEqual(Seq, yuzu_gw_guardian_store:last_seq()),
        ?assert(Seq > Before)
    end).

%%--------------------------------------------------------------------
%% The row is changed only by a swap of the whole row and removed only by a delete of the
%% row that was read (#10803; CH-15, ret-7)
%%--------------------------------------------------------------------

%% A delete names the row it read: a mark made after the read changed the row (its
%% generation rose), so the delete finds a different row and removes nothing. Deleting
%% the row as it stands, or a row that is gone, is reported, not assumed.
a_delete_is_conditional_on_the_row_that_was_read_test() ->
    with_store([], fun() ->
        ok = yuzu_gw_guardian_store:mark_owed(a, 0),
        Read = yuzu_gw_guardian_store:owed(a),
        ?assertMatch(#{gen := 1}, Read),
        ok = yuzu_gw_guardian_store:mark_owed(a, 5),
        ?assertMatch(#{gen := 2}, yuzu_gw_guardian_store:owed(a)),
        ?assertEqual(false, yuzu_gw_guardian_store:delete_owed(Read)),
        ?assertMatch(#{gen := 2}, yuzu_gw_guardian_store:owed(a)),
        ?assertEqual(1, yuzu_gw_guardian_store:owed_count()),
        Now = yuzu_gw_guardian_store:owed(a),
        ?assertEqual(true, yuzu_gw_guardian_store:delete_owed(Now)),
        ?assertEqual(false, yuzu_gw_guardian_store:delete_owed(Now)),
        ?assertEqual(none, yuzu_gw_guardian_store:owed(a)),
        ?assertEqual(0, yuzu_gw_guardian_store:owed_count())
    end).

%% Every mark of a row that exists raises its generation by exactly one, however many
%% processes mark at once: a swap that lost its race reads again and tries again, so no
%% mark is lost and none is counted twice (the acked marks are the final generation).
concurrent_marks_each_raise_the_generation_once_test() ->
    with_store([], fun() ->
        Agents = lists:seq(1, 20),
        Parent = self(),
        Pids = [spawn_link(fun() ->
                    [ok = yuzu_gw_guardian_store:mark_owed(A, I) || _ <- lists:seq(1, 10), A <- Agents],
                    Parent ! {done, self()}
                end) || I <- lists:seq(1, 50)],
        [receive {done, P} -> ok after 30000 -> error(timeout) end || P <- Pids],
        Gens = lists:usort([maps:get(gen, yuzu_gw_guardian_store:owed(A), missing) || A <- Agents]),
        ?assertEqual([500], Gens),
        ?assertEqual(20, yuzu_gw_guardian_store:owed_count())
    end).

%%--------------------------------------------------------------------
%% Session and peer on the entry, and the mark of a session (#10803)
%%--------------------------------------------------------------------

%% An entry carries the session id and peer its session stamped at admission, through take,
%% release and a scan; origin/1 reads them without the frame; every other read is as before.
an_entry_carries_its_sessions_origin_test() ->
    with_store([], fun() ->
        {ok, S} = yuzu_gw_guardian_store:admit(a, frame(1), #{session => <<"s-1">>, peer => <<"10.0.0.1">>}, 5),
        {ok, S2} = yuzu_gw_guardian_store:admit(b, frame(2), #{}, 6),
        ?assertEqual({ok, #{session => <<"s-1">>, peer => <<"10.0.0.1">>}}, yuzu_gw_guardian_store:origin(S)),
        ?assertEqual({ok, #{session => undefined, peer => undefined}}, yuzu_gw_guardian_store:origin(S2)),
        ?assertMatch({ok, #{session := <<"s-1">>, peer := <<"10.0.0.1">>, in_flight := true}},
                     yuzu_gw_guardian_store:take(S)),
        ?assertEqual(ok, yuzu_gw_guardian_store:release(S, 1)),
        ?assertMatch([#{seq := S, session := <<"s-1">>, attempts := 1, in_flight := false}, #{seq := S2}],
                     yuzu_gw_guardian_store:scan()),
        ?assertMatch({S, a, 5, false}, yuzu_gw_guardian_store:oldest_idle()),
        ok = yuzu_gw_guardian_store:delete(S),
        ?assertEqual(gone, yuzu_gw_guardian_store:origin(S)),
        ?assertEqual(gone, yuzu_gw_guardian_store:origin(999999))
    end).

%% A row is made for the session of the give-up; a give-up of the same session raises it; of
%% another session it leaves the row, from the upstream process and from that session's own
%% admission refusal alike (COD-04: the refusing session is not necessarily the live one; the
%% registry decides, in yuzu_gw_guardian). A side without a session id matches any.
a_mark_names_its_session_and_another_sessions_upstream_mark_is_refused_test() ->
    with_store([], fun() ->
        Up = fun(S) -> #{session => S, peer => <<"p">>, from => upstream} end,
        ok = yuzu_gw_guardian_store:mark_owed(a, Up(<<"s-A">>), 100),
        ?assertMatch(#{session := <<"s-A">>, peer := <<"p">>, gen := 1, since_ms := 100},
                     yuzu_gw_guardian_store:owed(a)),
        ok = yuzu_gw_guardian_store:mark_owed(a, Up(<<"s-A">>), 200),
        ?assertMatch(#{session := <<"s-A">>, gen := 2, since_ms := 100}, yuzu_gw_guardian_store:owed(a)),
        Row = yuzu_gw_guardian_store:owed(a),
        %% an entry of an older session, given up later by the upstream process
        ok = yuzu_gw_guardian_store:mark_owed(a, Up(<<"s-OLD">>), 300),
        ?assertEqual(Row, yuzu_gw_guardian_store:owed(a)),
        %% another session's own refusal: the row is not the refusal's to replace either, and
        %% mark/4 hands the row back as it was read, for the caller that asks the registry
        ?assertEqual({ok, other_session, Row},
                     yuzu_gw_guardian_store:mark(a, #{session => <<"s-B">>, peer => <<"q">>,
                                                      from => session}, 400, undefined)),
        ok = yuzu_gw_guardian_store:mark_owed(a, #{session => <<"s-B">>, peer => <<"q">>, from => session}, 400),
        ?assertEqual(Row, yuzu_gw_guardian_store:owed(a)),
        %% without a session on either side the rows match
        ok = yuzu_gw_guardian_store:mark_owed(a, 500),
        ?assertMatch(#{session := <<"s-A">>, gen := 3}, yuzu_gw_guardian_store:owed(a)),
        ok = yuzu_gw_guardian_store:mark_owed(c, 600),
        ok = yuzu_gw_guardian_store:mark_owed(c, Up(<<"s-C">>), 700),
        ?assertMatch(#{session := undefined, gen := 2}, yuzu_gw_guardian_store:owed(c)),
        ?assertEqual(owed_rows_counted(), yuzu_gw_guardian_store:owed_count())
    end).

%% R3 (sec3-2 / G8-4): an upstream give-up that meets another session's row writes nothing and
%% hands back the row it read; replace_row/4 swaps that EXACT row (compare-and-swap) for a fresh
%% row of the entry's session, and leaves the row alone, answering `stale', when it is no longer
%% the row that was read (another writer got there first).
a_stale_row_is_replaced_only_while_it_is_the_row_that_was_read_test() ->
    with_store([], fun() ->
        Up = fun(S) -> #{session => S, peer => <<"p">>, from => upstream} end,
        {ok, created, _} = yuzu_gw_guardian_store:mark(a, Up(<<"s-1">>), 100, undefined),
        {ok, other_session, Stale} = yuzu_gw_guardian_store:mark(a, Up(<<"s-2">>), 200, <<"h">>),
        ?assertEqual(yuzu_gw_guardian_store:owed(a), Stale),
        ?assertMatch(#{session := <<"s-1">>}, Stale),
        %% the row as it was read: replaced, with the hold the caller minted
        {ok, replaced, New} = yuzu_gw_guardian_store:replace_row(Stale, Up(<<"s-2">>), 300, <<"h">>),
        ?assertMatch(#{session := <<"s-2">>, state := owed, gen := 1, hold_id := <<"h">>}, New),
        ?assertEqual(New, yuzu_gw_guardian_store:owed(a)),
        %% the same stale row again: the row is not that row any more, so nothing is written
        ?assertEqual(stale, yuzu_gw_guardian_store:replace_row(Stale, Up(<<"s-3">>), 400, <<"i">>)),
        ?assertEqual(New, yuzu_gw_guardian_store:owed(a)),
        %% a row changed after it was read (here raised by its own session): also left alone
        {ok, other_session, Read} = yuzu_gw_guardian_store:mark(a, Up(<<"s-4">>), 500, <<"j">>),
        {ok, raised, _} = yuzu_gw_guardian_store:mark(a, Up(<<"s-2">>), 600, undefined),
        ?assertEqual(stale, yuzu_gw_guardian_store:replace_row(Read, Up(<<"s-4">>), 700, <<"j">>)),
        ?assertMatch(#{session := <<"s-2">>, gen := 2}, yuzu_gw_guardian_store:owed(a)),
        %% no row at all: stale too (a deleted row is not resurrected by a stale decision)
        true = yuzu_gw_guardian_store:delete_owed(yuzu_gw_guardian_store:owed(a)),
        ?assertEqual(stale, yuzu_gw_guardian_store:replace_row(Read, Up(<<"s-4">>), 800, <<"j">>)),
        ?assertEqual(none, yuzu_gw_guardian_store:owed(a)),
        ?assertEqual(owed_rows_counted(), yuzu_gw_guardian_store:owed_count())
    end).

%% R3 (the registry names no session): adopt_row/3 keeps the row another session's mark found for
%% whichever session returns: the same count of one more report as a mark of its own session (an
%% `owed' row's Gen + 1; a `settled' one back to `owed' with the caller's hold), the session
%% `undefined' (it matches any), the rest as it was; a compare-and-swap on the exact row that was
%% read (`stale' when changed or gone); a row that keeps no custody is left as it is.
adopting_a_row_keeps_it_owed_for_any_session_test() ->
    with_store([], fun() ->
        Up = fun(S) -> #{session => S, peer => <<"p">>, from => upstream} end,
        {ok, created, _} = yuzu_gw_guardian_store:mark(a, Up(<<"s-1">>), 100, undefined),
        {ok, other_session, Row} = yuzu_gw_guardian_store:mark(a, Up(<<"s-2">>), 200, undefined),
        {ok, raised, New} = yuzu_gw_guardian_store:adopt_row(Row, 300, <<"h">>),
        ?assertMatch(#{session := undefined, state := owed, gen := 2, peer := <<"p">>, since_ms := 100}, New),
        ?assertEqual(New, yuzu_gw_guardian_store:owed(a)),
        %% the row it read has gone: nothing is written
        ?assertEqual(stale, yuzu_gw_guardian_store:adopt_row(Row, 400, <<"i">>)),
        ?assertEqual(New, yuzu_gw_guardian_store:owed(a)),
        %% a settled row goes back to owed with the hold, like any mark
        true = yuzu_gw_guardian_store:delete_owed(New),
        {ok, created, _} = yuzu_gw_guardian_store:mark(b, Up(<<"s-1">>), 100, <<"h0">>),
        {ok, _} = yuzu_gw_guardian_store:ask(b, <<"gwg-ask">>, 150),
        Asked = yuzu_gw_guardian_store:owed(b),
        {ok, raised, AskedNew} = yuzu_gw_guardian_store:adopt_row(Asked, 160, <<"h1">>),
        ?assertMatch(#{session := undefined, state := asked, gen := 2, ask_id := <<"gwg-ask">>}, AskedNew),
        %% no custody: left as it is, nothing counted
        true = yuzu_gw_guardian_store:delete_owed(AskedNew),
        {ok, created, _} = yuzu_gw_guardian_store:mark(c, Up(<<"s-1">>), 100, undefined),
        true = ets:update_element(yuzu_gw_guardian_hold, {owed, c}, {2, no_custody}),
        NoCopy = yuzu_gw_guardian_store:owed(c),
        ?assertEqual(no_custody, yuzu_gw_guardian_store:adopt_row(NoCopy, 500, <<"j">>)),
        ?assertEqual(NoCopy, yuzu_gw_guardian_store:owed(c)),
        ?assertEqual(owed_rows_counted(), yuzu_gw_guardian_store:owed_count())
    end).

%% UP3-3: a hold the agent acknowledged on ONE session says nothing of the next. adopt_row/3 moves
%% the row to no session (any session may take it), so the acknowledgement is cleared and the session
%% that comes back is sent a hold of its own on entry; a row that was never acknowledged stays so.
adopting_a_row_clears_the_hold_acknowledgement_test() ->
    with_store([], fun() ->
        Up = fun(S) -> #{session => S, peer => <<"p">>, from => upstream} end,
        {ok, created, _} = yuzu_gw_guardian_store:mark(a, Up(<<"s-1">>), 100, <<"h0">>),
        {ok, _} = yuzu_gw_guardian_store:ack_hold(a, <<"h0">>),
        ?assertMatch(#{hold_acked := true}, yuzu_gw_guardian_store:owed(a)),
        {ok, other_session, Row} = yuzu_gw_guardian_store:mark(a, Up(<<"s-2">>), 200, undefined),
        {ok, raised, New} = yuzu_gw_guardian_store:adopt_row(Row, 300, <<"h1">>),
        ?assertMatch(#{session := undefined, hold_acked := false}, New),
        ?assertEqual(New, yuzu_gw_guardian_store:owed(a)),
        %% the returning session is sent its hold at once on entry
        ?assertMatch({send, _, _}, yuzu_gw_guardian_signal:hold_on_entry(a, <<"s-2">>))
    end).

%% A row that keeps no custody is not touched by an upstream give-up of its own session. Another
%% session's refusal does not replace it by itself either (the refusing session is not necessarily
%% the live one); when the registry names that session, replace_row/4 does (the new session may
%% hold custody).
a_no_custody_row_is_replaced_only_by_a_newer_session_test() ->
    with_store([], fun() ->
        ok = yuzu_gw_guardian_store:mark_owed(a, #{session => <<"s-A">>, from => upstream}, 1),
        %% (no operation makes this state yet: the answer rule that does is a later commit)
        true = ets:update_element(yuzu_gw_guardian_hold, {owed, a}, {2, no_custody}),
        ?assertMatch(#{state := no_custody}, yuzu_gw_guardian_store:owed(a)),
        ok = yuzu_gw_guardian_store:mark_owed(a, #{session => <<"s-A">>, from => upstream}, 5),
        ?assertMatch(#{state := no_custody, gen := 1}, yuzu_gw_guardian_store:owed(a)),
        ok = yuzu_gw_guardian_store:mark_owed(a, #{session => <<"s-B">>, from => session}, 9),
        ?assertMatch(#{state := no_custody, session := <<"s-A">>}, yuzu_gw_guardian_store:owed(a)),
        {ok, other_session, Stale} = yuzu_gw_guardian_store:mark(a, #{session => <<"s-B">>,
                                                                      from => session}, 9, <<"h">>),
        {ok, replaced, _} = yuzu_gw_guardian_store:replace_row(Stale, #{session => <<"s-B">>}, 9, <<"h">>),
        ?assertMatch(#{state := owed, session := <<"s-B">>}, yuzu_gw_guardian_store:owed(a))
    end).

%%--------------------------------------------------------------------
%% The per-peer share (#10803; sec8-4)
%%--------------------------------------------------------------------

peer(Addr) -> #{session => <<"s">>, peer => Addr}.

admit_from(Agent, Frame, Addr) ->
    yuzu_gw_guardian_store:admit(Agent, Frame, peer(Addr), 0).

%% The key: IPv4 as it is, IPv6 cut to its /64, an IPv4-mapped IPv6 address the IPv4 host it
%% names, and no key (no bound) for everything else: the placeholder the session uses for an
%% unknown address, an address that does not parse, a zone id, anything that is not text.
the_peer_key_test() ->
    K = fun yuzu_gw_guardian_store:peer_key/1,
    ?assertEqual(K(<<"192.0.2.7">>), K(<<"192.0.2.7">>)),
    ?assertNotEqual(K(<<"192.0.2.7">>), K(<<"192.0.2.8">>)),
    %% IPv6: the /64 is the key
    ?assertEqual(K(<<"2001:db8:1:2::1">>), K(<<"2001:db8:1:2:ffff:ffff:ffff:ffff">>)),
    ?assertNotEqual(K(<<"2001:db8:1:2::1">>), K(<<"2001:db8:1:3::1">>)),
    %% a v4-mapped address is the host it names, in either text form, so a listener that
    %% reports it unfolded does not split the host from its IPv4 spelling
    ?assertEqual(K(<<"192.0.2.7">>), K(<<"::ffff:192.0.2.7">>)),
    ?assertEqual(K(<<"192.0.2.7">>), K(<<"::ffff:c000:207">>)),
    %% an address in the mapped range is not folded into one bucket for the fleet
    ?assertNotEqual(K(<<"::ffff:192.0.2.7">>), K(<<"::ffff:192.0.2.8">>)),
    %% a link-local address with a zone id parses: it is its /64 (the origin never writes one)
    ?assertEqual(K(<<"fe80::1">>), K(<<"fe80::1%eth0">>)),
    [?assertEqual(none, K(Bad))
     || Bad <- [<<"unknown">>, <<"invalid">>, <<>>, <<"not an address">>, <<"192.0.2.256">>,
                <<"192.0.2.7:443">>, <<"[2001:db8::1]">>,
                binary:copy(<<"a">>, 300), <<255, 254>>, undefined, 42, "192.0.2.7"]].

%% The off switch and the setting, read once: default 4, valid 1 to 16, 1 takes no peer counters.
the_peer_divisor_is_read_once_and_bounded_test() ->
    with_production_store([], fun() -> undefined end, fun() ->
        ?assertMatch(#{entries := _, bytes := _}, yuzu_gw_guardian_store:peer_limits())
    end),
    [begin
         Lines = capture_logs(fun() ->
             with_production_store([{guardian_hold_peer_divisor, Bad}], fun() -> undefined end, fun() ->
                 ?assertEqual(yuzu_gw_guardian_store:peer_limits(), peer_limits_at_divisor(4))
             end)
         end),
         ?assertMatch([_], [T || {warning, T} <- Lines,
                                 string:find(T, "guardian_hold_peer_divisor") =/= nomatch])
     end || Bad <- [0, 17, -1, <<"4">>, 4.0]],
    [with_production_store([{guardian_hold_peer_divisor, D}], fun() -> undefined end, fun() ->
         ?assertEqual(peer_limits_at_divisor(D), yuzu_gw_guardian_store:peer_limits())
     end) || D <- [1, 2, 4, 16]],
    %% read once: a later change of the key does not move the table in force
    with_production_store([{guardian_hold_peer_divisor, 2}], fun() -> undefined end, fun() ->
        Before = yuzu_gw_guardian_store:peer_limits(),
        application:set_env(yuzu_gw, guardian_hold_peer_divisor, 16),
        ?assertEqual(Before, yuzu_gw_guardian_store:peer_limits())
    end).

%% The arithmetic of #10803: a peer may hold budget div Divisor bytes and
%% max(768, cap div Divisor) entries; 1 is `off'. At the 8 MiB minimum budget and the default
%% divisor the share is 2 MiB, so two tails (768 KiB each) fit.
peer_limits_at_divisor(1) -> off;
peer_limits_at_divisor(D) ->
    #{entries => max(768, 250000 div D), bytes => max(268435456 div D, 2 * 786432)}.

the_peer_share_arithmetic_test() ->
    with_production_store([{guardian_hold_max_bytes, 8 * ?MIB}], fun() -> undefined end, fun() ->
        ?assertEqual(#{entries => 62500, bytes => 2 * ?MIB}, yuzu_gw_guardian_store:peer_limits())
    end),
    with_production_store([{guardian_hold_max, 1000}], fun() -> undefined end, fun() ->
        ?assertEqual(#{entries => 768, bytes => 64 * ?MIB}, yuzu_gw_guardian_store:peer_limits())
    end),
    %% never below two tails, whatever the divisor: at 8 MiB and 1/16 the share would be 512 KiB
    with_production_store([{guardian_hold_max_bytes, 8 * ?MIB}, {guardian_hold_peer_divisor, 16}],
                          fun() -> undefined end, fun() ->
        ?assertMatch(#{bytes := 1572864}, yuzu_gw_guardian_store:peer_limits())
    end).

%% CH-22 (#10803): a peer that enrols many agent ids cannot take more than its
%% share of the hold. 64 identities at ONE address fill their entry share and then every frame of
%% theirs is refused `peer_full'; 20 honest agents at other addresses are admitted throughout;
%% nothing is evicted by any refusal; when the hog's frames go (expiry), the share and every
%% per-agent row are given back.
ch22_many_identities_at_one_address_hold_at_most_their_share_test() ->
    with_production_store([{guardian_hold_max, 1000}], fun() -> undefined end, fun() ->
        #{entries := PeerEntries} = yuzu_gw_guardian_store:peer_limits(),
        ?assertEqual(768, PeerEntries),
        Hogs = [<<"hog-", (integer_to_binary(I))/binary>> || I <- lists:seq(1, 64)],
        Honest = [<<"honest-", (integer_to_binary(I))/binary>> || I <- lists:seq(1, 20)],
        HogResults = [{H, admit_from(H, frame(N), <<"198.51.100.9">>)}
                      || N <- lists:seq(1, 14), H <- Hogs],
        Held = [Seq || {_, {ok, Seq}} <- HogResults],
        Refused = lists:usort([R || {_, {error, R}} <- HogResults]),
        ?assertEqual(768, length(Held)),
        ?assertEqual([peer_full], Refused),
        ?assertEqual(768, yuzu_gw_guardian_store:peer_count(yuzu_gw_guardian_store:peer_key(<<"198.51.100.9">>))),
        %% the honest agents, each at its own address, are admitted: the node has room the hog could not take
        HonestResults = [admit_from(A, frame(N), <<"203.0.113.", (integer_to_binary(I))/binary>>)
                         || {I, A} <- lists:zip(lists:seq(1, 20), Honest), N <- lists:seq(1, 10)],
        ?assertEqual([], [R || {error, R} <- HonestResults]),
        ?assertEqual(768 + 200, maps:get(count, yuzu_gw_guardian_store:counts())),
        %% a refusal evicted nothing
        ?assertEqual(lists:sort(Held),
                     lists:sort([maps:get(seq, E) || E <- yuzu_gw_guardian_store:scan(),
                                 lists:member(maps:get(agent, E), Hogs)])),
        ?debugFmt("CH-22: 64 identities at one address held ~b of ~b frames (cap ~b); 20 honest agents held 200 of 200",
                  [length(Held), length(HogResults), PeerEntries]),
        %% expiry of the hog's frames gives the share and every agent row back
        [yuzu_gw_guardian_store:delete(S) || S <- Held],
        ?assertEqual(0, yuzu_gw_guardian_store:peer_count(yuzu_gw_guardian_store:peer_key(<<"198.51.100.9">>))),
        ?assertEqual([], [H || H <- Hogs, yuzu_gw_guardian_store:agent_count(H) =/= 0]),
        ?assertEqual([], ets:lookup(yuzu_gw_guardian_hold,
                                    {peer, yuzu_gw_guardian_store:peer_key(<<"198.51.100.9">>)})),
        ?assertEqual(20, length([K || {{peer, _} = K, _, _} <- ets:tab2list(yuzu_gw_guardian_hold)])),
        %% and the hog is admitted again
        ?assertMatch({ok, _}, admit_from(hd(Hogs), frame(99), <<"198.51.100.9">>))
    end).

%% The bytes share is the same rule on bytes: at the 8 MiB budget the peer holds at most 2 MiB.
a_peer_is_refused_over_its_byte_share_test() ->
    with_production_store([{guardian_hold_max_bytes, 8 * ?MIB}, {guardian_hold_max_per_agent, 10000}],
                          fun() -> undefined end, fun() ->
        Big = frame_of_size(100 * 1024),
        Results = [admit_from(<<"agent-", (integer_to_binary(I))/binary>>, Big, <<"198.51.100.9">>)
                   || I <- lists:seq(1, 30)],
        Ok = [S || {ok, S} <- Results],
        ?assertEqual([peer_full], lists:usort([R || {error, R} <- Results])),
        ?assert(length(Ok) * 100 * 1024 =< 2 * ?MIB),
        ?assert((length(Ok) + 1) * fb(Big) > 2 * ?MIB),
        ?assertEqual(length(Ok) * fb(Big),
                     yuzu_gw_guardian_store:peer_bytes(yuzu_gw_guardian_store:peer_key(<<"198.51.100.9">>)))
    end).

%% A refusal leaves every counter as it found it, and the order is agent, peer, node: the first
%% bound a frame is over is the one named.
a_peer_refusal_changes_nothing_and_the_order_is_agent_peer_node_test() ->
    with_production_store([{guardian_hold_max, 1000}], fun() -> undefined end, fun() ->
        P = <<"198.51.100.9">>,
        Key = yuzu_gw_guardian_store:peer_key(P),
        %% fill the peer share with 2 agents of 384 and the third of 0
        [{ok, _} = admit_from(<<"a">>, frame(N), P) || N <- lists:seq(1, 512)],
        [{ok, _} = admit_from(<<"b">>, frame(N), P) || N <- lists:seq(1, 256)],
        Before = {yuzu_gw_guardian_store:counts(), yuzu_gw_guardian_store:agent_count(<<"c">>),
                  yuzu_gw_guardian_store:peer_count(Key), yuzu_gw_guardian_store:peer_bytes(Key)},
        ?assertEqual({error, peer_full}, admit_from(<<"c">>, frame(1), P)),
        ?assertEqual(Before, {yuzu_gw_guardian_store:counts(), yuzu_gw_guardian_store:agent_count(<<"c">>),
                              yuzu_gw_guardian_store:peer_count(Key), yuzu_gw_guardian_store:peer_bytes(Key)}),
        %% agent first: `a' is over its own 512 and the peer is over too: agent_full
        ?assertEqual({error, agent_full}, admit_from(<<"a">>, frame(9999), P)),
        ?assertEqual(Before, {yuzu_gw_guardian_store:counts(), yuzu_gw_guardian_store:agent_count(<<"c">>),
                              yuzu_gw_guardian_store:peer_count(Key), yuzu_gw_guardian_store:peer_bytes(Key)})
    end),
    %% peer before node: the node is full too, the peer is named
    with_production_store([{guardian_hold_max, 1000}], fun() -> undefined end, fun() ->
        Q = <<"198.51.100.10">>,
        [{ok, _} = admit_from(<<"x", (integer_to_binary(I))/binary>>, frame(N), <<"203.0.113.", (integer_to_binary(I))/binary>>)
         || I <- lists:seq(1, 5), N <- lists:seq(1, 200)],
        ?assertEqual(1000, maps:get(count, yuzu_gw_guardian_store:counts())),
        %% node full: a frame of a peer under its share is queue_full, and the peer counter is rolled back
        QKey = yuzu_gw_guardian_store:peer_key(Q),
        ?assertEqual({error, queue_full}, admit_from(<<"p1">>, frame(1), Q)),
        ?assertEqual(0, yuzu_gw_guardian_store:peer_count(QKey)),
        ?assertEqual(0, yuzu_gw_guardian_store:peer_bytes(QKey))
    end).

%% An unknown peer is not bucketed: any number of frames, from any number of agents, of the
%% placeholder address, an address that does not parse or no peer at all, are never `peer_full'
%% (a bucket for "unknown" would put every agent behind one proxy into one share).
an_unknown_peer_is_not_bucketed_test() ->
    with_production_store([{guardian_hold_max, 1000}], fun() -> undefined end, fun() ->
        Addrs = [<<"unknown">>, <<"invalid">>, <<>>, <<"not an address">>, undefined],
        Results = [yuzu_gw_guardian_store:admit(<<"u", (integer_to_binary(I))/binary>>, frame(N),
                                                case A of undefined -> #{session => <<"s">>}; _ -> peer(A) end, 0)
                   || {I, A} <- lists:zip(lists:seq(1, 5), Addrs), N <- lists:seq(1, 150)],
        ?assertEqual([], [R || {error, R} <- Results]),
        ?assertEqual(750, maps:get(count, yuzu_gw_guardian_store:counts())),
        ?assertEqual([], [K || {{peer, _} = K, _, _} <- ets:tab2list(yuzu_gw_guardian_hold)])
    end).

%% Divisor 1 is off: no peer counter is taken at all, and a delete frees none.
the_peer_bound_off_takes_no_counters_test() ->
    with_production_store([{guardian_hold_max, 1000}, {guardian_hold_peer_divisor, 1}],
                          fun() -> undefined end, fun() ->
        ?assertEqual(off, yuzu_gw_guardian_store:peer_limits()),
        Seqs = [begin {ok, S} = admit_from(<<"a", (integer_to_binary(I))/binary>>, frame(N), <<"198.51.100.9">>), S end
                || I <- lists:seq(1, 4), N <- lists:seq(1, 200)],
        ?assertEqual(800, length(Seqs)),
        ?assertEqual([], [K || {{peer, _} = K, _, _} <- ets:tab2list(yuzu_gw_guardian_hold)]),
        [yuzu_gw_guardian_store:delete(S) || S <- Seqs],
        ?assertEqual(#{count => 0, bytes => 0}, yuzu_gw_guardian_store:counts())
    end).

%% `peer_full' is a refusal at admission like agent_full: it is in the give-up table, returned and
%% owed, never accepted. (The table's own test lists the rows; this pins the reason.)
peer_full_is_returned_and_owed_test() ->
    ?assertMatch(#{counter := returned, owed := true, after_acceptance := false},
                 yuzu_gw_guardian:disposition(peer_full)).

%%--------------------------------------------------------------------
%% K4 (COD-02): the counters follow the rows, whatever dies
%%--------------------------------------------------------------------

%% The capacity counters (node count and bytes, per agent, per peer bucket) are changed in
%% several steps, in the process that admits or deletes. A kill between two of them leaves a
%% count that no row accounts for. Normal operation takes no lock: each admit and delete only
%% writes a reservation row `{{resv, Pid}}' (in the `yuzu_gw_guardian_resv' table) for the span of its steps (and looks that no repair
%% has put up the gate). A reservation whose process is dead is a kill inside the span: settle/0
%% (the upstream process at start and on its tick) puts the gate up, waits for the live
%% reservations to end, sets every counter from the rows and removes the dead reservations.
%% These tests kill a process at every step of an admit and of a delete, and then repair.
-define(HOLD, yuzu_gw_guardian_hold).
-define(RESV, yuzu_gw_guardian_resv).
-define(DIE, {yuzu_gw_guardian_store, die_at}).
-define(PAUSE, {yuzu_gw_guardian_store, pause_at}).

fault_points() ->
    [admit_reserved, admit_agent, admit_peer, admit_count, admit_bytes, admit_row, admit_woken,
     delete_reserved, delete_taken, delete_bytes, delete_count, delete_peer, delete_agent].

a_kill_at_every_step_leaves_the_counters_equal_to_the_rows_test_() ->
    [{lists:flatten(io_lib:format("a kill at ~p", [P])),
      fun() -> with_store([], fun() -> killed_at(P) end) end} || P <- fault_points()].

killed_at(Point) ->
    Origin = #{peer => <<"10.0.0.1">>},
    {ok, S1} = yuzu_gw_guardian_store:admit(<<"a">>, frame(1), Origin, 0),
    {ok, _S2} = yuzu_gw_guardian_store:admit(<<"b">>, frame(2), Origin, 0),
    Op = case Point of
             admit_reserved -> fun() -> yuzu_gw_guardian_store:admit(<<"a">>, frame(3), Origin, 0) end;
             admit_agent -> fun() -> yuzu_gw_guardian_store:admit(<<"a">>, frame(3), Origin, 0) end;
             admit_peer  -> fun() -> yuzu_gw_guardian_store:admit(<<"a">>, frame(3), Origin, 0) end;
             admit_count -> fun() -> yuzu_gw_guardian_store:admit(<<"a">>, frame(3), Origin, 0) end;
             admit_bytes -> fun() -> yuzu_gw_guardian_store:admit(<<"a">>, frame(3), Origin, 0) end;
             admit_row   -> fun() -> yuzu_gw_guardian_store:admit(<<"a">>, frame(3), Origin, 0) end;
             admit_woken -> fun() -> yuzu_gw_guardian_store:admit(<<"a">>, frame(3), Origin, 0) end;
             _           -> fun() -> yuzu_gw_guardian_store:delete(S1) end
         end,
    ?assertEqual(killed, die_at(Point, Op)),
    %% the kill left a reservation of a dead process: the repair finds it and sets the counters
    ?assertEqual(repaired, yuzu_gw_guardian_store:settle()),
    assert_counters_match_rows(),
    ?assertEqual(clean, yuzu_gw_guardian_store:settle()),
    %% the store still works: an agent whose rows are all gone is admitted again, and a
    %% delete of everything leaves every counter at zero
    [ok = yuzu_gw_guardian_store:delete(maps:get(seq, E)) || E <- yuzu_gw_guardian_store:scan()],
    assert_counters_match_rows(),
    ?assertEqual(#{count => 0, bytes => 0}, yuzu_gw_guardian_store:counts()),
    ?assertMatch({ok, _}, yuzu_gw_guardian_store:admit(<<"a">>, frame(4), Origin, 0)),
    assert_counters_match_rows().

%% An exception (not a kill) at a step runs the operation's `after', which removes its own
%% reservation: the counters it left half changed must still be found and repaired.
an_exception_at_every_step_is_repaired_test_() ->
    [{lists:flatten(io_lib:format("an exception at ~p", [P])),
      fun() -> with_store([], fun() -> raised_at(P) end) end} || P <- fault_points()].

raised_at(Point) ->
    Origin = #{peer => <<"10.0.0.1">>},
    {ok, S1} = yuzu_gw_guardian_store:admit(<<"a">>, frame(1), Origin, 0),
    {ok, _S2} = yuzu_gw_guardian_store:admit(<<"b">>, frame(2), Origin, 0),
    Op = case Point of
             delete_reserved -> fun() -> yuzu_gw_guardian_store:delete(S1) end;
             delete_taken -> fun() -> yuzu_gw_guardian_store:delete(S1) end;
             delete_bytes -> fun() -> yuzu_gw_guardian_store:delete(S1) end;
             delete_count -> fun() -> yuzu_gw_guardian_store:delete(S1) end;
             delete_peer -> fun() -> yuzu_gw_guardian_store:delete(S1) end;
             delete_agent -> fun() -> yuzu_gw_guardian_store:delete(S1) end;
             _ -> fun() -> yuzu_gw_guardian_store:admit(<<"a">>, frame(3), Origin, 0) end
         end,
    ?assertEqual({raised, {injected, Point}}, raise_at(Point, Op)),
    %% the span's own reservation is gone, and a marker is left for the repair
    ?assertEqual([], [P || P <- reservations(), is_pid(P)]),
    ?assertMatch([{failed, _}], [P || P <- reservations(), not is_pid(P)]),
    ?assertEqual(repaired, yuzu_gw_guardian_store:settle()),
    assert_counters_match_rows(),
    ?assertEqual(clean, yuzu_gw_guardian_store:settle()),
    ?assertEqual([], ets:tab2list(?RESV)),
    [ok = yuzu_gw_guardian_store:delete(maps:get(seq, E)) || E <- yuzu_gw_guardian_store:scan()],
    ?assertEqual(#{count => 0, bytes => 0}, yuzu_gw_guardian_store:counts()),
    assert_counters_match_rows().

%% admit_with/5: the caller's follow-up runs inside the admit's reservation, with the sequence
%% number of the row that was just written, so a kill in it is a kill the repair sees.
admit_with_runs_the_follow_up_inside_the_reservation_test() ->
    with_store([], fun() ->
        Me = self(),
        {ok, Seq} = yuzu_gw_guardian_store:admit_with(
                      <<"a">>, frame(1), #{}, 0,
                      fun(S) -> Me ! {held, S, reservations(), yuzu_gw_guardian_store:scan()} end),
        receive {held, Seq, Resv, Rows} ->
                ?assertEqual([Me], Resv),
                ?assertEqual([Seq], [maps:get(seq, R) || R <- Rows])
        after 1000 -> erlang:error(follow_up_not_run) end,
        ?assertEqual([], reservations()),
        assert_counters_match_rows()
    end).

admit_with_does_not_run_the_follow_up_on_a_refusal_test() ->
    with_store([{guardian_hold_max_per_agent, 16}], fun() ->
        [{ok, _} = yuzu_gw_guardian_store:admit(<<"a">>, frame(N), #{}, 0) || N <- lists:seq(1, 16)],
        Me = self(),
        ?assertEqual({error, agent_full},
                     yuzu_gw_guardian_store:admit_with(<<"a">>, frame(17), #{}, 0,
                                                      fun(S) -> Me ! {ran, S} end)),
        receive {ran, _} -> erlang:error(follow_up_ran_on_refusal) after 0 -> ok end
    end).

%% A kill in the follow-up leaves the row and a dead reservation, which the repair finds.
a_kill_in_the_admit_follow_up_is_repaired_test() ->
    with_store([], fun() ->
        ?assertEqual(killed,
                     die_at_with(fun() -> yuzu_gw_guardian_store:admit_with(
                                            <<"a">>, frame(1), #{}, 0,
                                            fun(_) -> exit(self(), kill), receive never -> ok end end)
                                 end)),
        ?assertEqual(1, length(yuzu_gw_guardian_store:scan())),
        ?assertEqual(repaired, yuzu_gw_guardian_store:settle()),
        assert_counters_match_rows()
    end).

%% Run Op in a process; its exit reason.
die_at_with(Op) ->
    {_Pid, Ref} = spawn_monitor(fun() -> _ = Op() end),
    receive {'DOWN', Ref, process, _, Reason} -> Reason after 5000 -> timeout end.

%% Run Op in a process that raises an error at Point; what it raised.
raise_at(Point, Op) ->
    {_Pid, Ref} = spawn_monitor(fun() -> put({yuzu_gw_guardian_store, raise_at}, Point), _ = Op() end),
    receive {'DOWN', Ref, process, _, {Reason, _Stack}} -> {raised, Reason};
            {'DOWN', Ref, process, _, Reason} -> Reason
    after 5000 -> timeout end.

%% A refusal gives back what it reserved; a kill in the middle of that leaves the same wrong
%% counters as a kill in the middle of an admit that is kept.
a_kill_in_the_middle_of_a_refusal_is_repaired_test() ->
    with_store([{guardian_hold_max_per_agent, 16}], fun() ->
        Origin = #{peer => <<"10.0.0.1">>},
        [{ok, _} = yuzu_gw_guardian_store:admit(<<"a">>, frame(N), Origin, 0) || N <- lists:seq(1, 16)],
        ?assertEqual(killed, die_at(admit_refused,
                                    fun() -> yuzu_gw_guardian_store:admit(<<"a">>, frame(17), Origin, 0) end)),
        ?assertEqual(repaired, yuzu_gw_guardian_store:settle()),
        assert_counters_match_rows(),
        ?assertEqual(16, yuzu_gw_guardian_store:agent_count(<<"a">>))
    end).

%% Run Op in a process that dies at Point; its exit reason.
die_at(Point, Op) ->
    {_Pid, Ref} = spawn_monitor(fun() -> put(?DIE, Point), _ = Op() end),
    receive {'DOWN', Ref, process, _, Reason} -> Reason after 5000 -> timeout end.

%% Every counter equals what the rows say.
assert_counters_match_rows() ->
    #{count := Count, bytes := Bytes} = yuzu_gw_guardian_store:counts(),
    Rows = yuzu_gw_guardian_store:scan(),
    ?assertEqual({length(Rows), lists:sum([maps:get(bytes, R) || R <- Rows])}, {Count, Bytes}),
    Tally = fun(KeyOf) ->
                lists:foldl(fun(R, Acc) ->
                                case KeyOf(R) of
                                    none -> Acc;
                                    K -> maps:update_with(K, fun({N, B}) -> {N + 1, B + maps:get(bytes, R)} end,
                                                          {1, maps:get(bytes, R)}, Acc)
                                end
                            end, #{}, Rows)
            end,
    Raw = fun(Kind) ->
              maps:from_list([{K, {N, B}} || {{Kd, K}, N, B} <- ets:tab2list(?HOLD), Kd =:= Kind])
          end,
    ?assertEqual(Tally(fun(#{agent := A}) -> A end), Raw(agent)),
    ?assertEqual(Tally(fun(#{peer := P}) -> peer_key_of(P) end), Raw(peer)),
    ok.

peer_key_of(Peer) -> yuzu_gw_guardian_store:peer_key(Peer).

%% Reservation rows of the table, by pid.
reservations() ->
    lists:sort([P || {{resv, P}} <- ets:tab2list(?RESV)]).

%% Normal operation leaves no reservation behind, however the admit or the delete ends.
no_reservation_outlives_an_admit_or_a_delete_test() ->
    with_store([{guardian_hold_max_per_agent, 16}], fun() ->
        Origin = #{peer => <<"10.0.0.1">>},
        Seqs = [begin {ok, S} = yuzu_gw_guardian_store:admit(<<"a">>, frame(N), Origin, 0), S end
                || N <- lists:seq(1, 16)],
        ?assertEqual({error, agent_full}, yuzu_gw_guardian_store:admit(<<"a">>, frame(17), Origin, 0)),
        ?assertEqual({error, too_large}, yuzu_gw_guardian_store:admit(<<"b">>, #{payload => binary:copy(<<0>>, 200000)},
                                                                      Origin, 0)),
        [ok = yuzu_gw_guardian_store:delete(S) || S <- Seqs],
        ok = yuzu_gw_guardian_store:delete(hd(Seqs)),
        ?assertEqual([], reservations()),
        ?assertEqual(clean, yuzu_gw_guardian_store:settle())
    end).

%% A process that is still inside its span is never "repaired" and blocks nobody: a delete and
%% a second admit finish while the first admit is paused between its reservation and its row (no
%% lock to wait for), and a repair that meets it with a killed process's reservation leaves the
%% counters alone until it ends. A recount that took the counters from a scan while an admit
%% was between its reservation and its row would leave them one short for good.
a_live_admit_blocks_nobody_and_is_never_repaired_test() ->
    with_store([], fun() ->
        Origin = #{peer => <<"10.0.0.1">>},
        Test = self(),
        {ok, S0} = yuzu_gw_guardian_store:admit(<<"c">>, frame(9), Origin, 0),
        P = spawn(fun() ->
                      put(?PAUSE, {admit_count, Test}),
                      Test ! {done, self(), yuzu_gw_guardian_store:admit(<<"a">>, frame(1), Origin, 0)}
                  end),
        receive {paused, P, admit_count} -> ok after 5000 -> erlang:error(no_pause) end,
        %% a delete and a second admit (same agent, same peer) finish while P holds its reservation
        Q = spawn(fun() ->
                      Test ! {done, self(), {yuzu_gw_guardian_store:delete(S0),
                                             yuzu_gw_guardian_store:admit(<<"a">>, frame(2), Origin, 0)}}
                  end),
        receive {done, Q, {ok, {ok, _}}} -> ok
        after 2000 -> erlang:error(delete_or_admit_waited_for_a_paused_admit) end,
        %% a process killed inside its span while P is still inside its own
        ?assertEqual(killed, die_at(admit_bytes,
                                    fun() -> yuzu_gw_guardian_store:admit(<<"b">>, frame(3), Origin, 0) end)),
        Before = {yuzu_gw_guardian_store:counts(), ets:tab2list(?HOLD), ets:tab2list(?RESV)},
        ?assertEqual(deferred, yuzu_gw_guardian_store:settle()),
        ?assertEqual(Before, {yuzu_gw_guardian_store:counts(), ets:tab2list(?HOLD), ets:tab2list(?RESV)}),
        P ! resume,
        receive {done, P, {ok, _}} -> ok after 5000 -> erlang:error(first_not_done) end,
        ?assertEqual(repaired, yuzu_gw_guardian_store:settle()),
        assert_counters_match_rows(),
        ?assertEqual([], reservations())
    end).

%% While a repair has the gate up a new admit or delete steps aside and waits (its reservation is
%% taken back, so the repair never waits for it); it goes on when the gate is gone. A gate whose
%% owner died is removed by the one that finds it.
a_repair_in_progress_holds_new_operations_at_the_gate_test() ->
    with_store([], fun() ->
        Origin = #{peer => <<"10.0.0.1">>},
        Test = self(),
        {ok, S1} = yuzu_gw_guardian_store:admit(<<"a">>, frame(1), Origin, 0),
        Holder = spawn(fun() -> receive stop -> ok end end),
        true = ets:insert(?RESV, {gate, Holder}),
        Adm = spawn(fun() -> Test ! {done, self(), yuzu_gw_guardian_store:admit(<<"b">>, frame(2), Origin, 0)} end),
        Del = spawn(fun() -> Test ! {done, self(), yuzu_gw_guardian_store:delete(S1)} end),
        receive {done, Adm, _} -> erlang:error(admit_ignored_the_gate)
        after 150 -> ok end,
        receive {done, Del, _} -> erlang:error(delete_ignored_the_gate)
        after 0 -> ok end,
        %% they wait without a reservation: a repair would not be kept waiting by them
        ?assertEqual([], reservations()),
        true = ets:delete(?RESV, gate),
        receive {done, Adm, {ok, _}} -> ok after 5000 -> erlang:error(admit_still_waiting) end,
        receive {done, Del, ok} -> ok after 5000 -> erlang:error(delete_still_waiting) end,
        assert_counters_match_rows(),
        Holder ! stop,
        %% a gate left by a dead repairer is cleared by whoever meets it
        Dead = spawn(fun() -> ok end),
        wait_dead(Dead),
        true = ets:insert(?RESV, {gate, Dead}),
        ?assertMatch({ok, _}, yuzu_gw_guardian_store:admit(<<"b">>, frame(3), Origin, 0)),
        ?assertEqual([], ets:lookup(?RESV, gate)),
        assert_counters_match_rows()
    end).

wait_dead(Pid) ->
    case is_process_alive(Pid) of
        true  -> timer:sleep(1), wait_dead(Pid);
        false -> ok
    end.

%% Normal operation keeps the bounds: 12 processes admit 10 frames each for one agent with a cap
%% of 16, and no more than 16 are held (an admit that is itself about to be refused briefly holds
%% a reservation, so a refusal may come marginally early: the bound is never exceeded), the rest
%% are refused as agent_full, and the counters equal the rows.
concurrent_admission_never_exceeds_the_bound_test() ->
    with_store([{guardian_hold_max_per_agent, 16}], fun() ->
        Test = self(),
        Ps = [spawn(fun() ->
                        R = [yuzu_gw_guardian_store:admit(<<"a">>, frame(I * 100 + J),
                                                          #{peer => <<"10.0.0.1">>}, 0)
                             || J <- lists:seq(1, 10)],
                        Test ! {done, self(), R}
                    end) || I <- lists:seq(1, 12)],
        Results = lists:append([receive {done, P, R} -> R after 10000 -> [] end || P <- Ps]),
        Held = length([ok || {ok, _} <- Results]),
        ?assert(Held >= 1 andalso Held =< 16),
        ?assertEqual(120 - Held, length([ok || {error, agent_full} <- Results])),
        ?assertEqual(Held, yuzu_gw_guardian_store:agent_count(<<"a">>)),
        assert_counters_match_rows()
    end).

%% Kill churn, as the review ran it: 16 processes admit and delete in a loop and are killed and
%% replaced for a while. The deterministic tests above kill at every step; this one kills wherever
%% the scheduler happens to be. Afterwards the counters equal the rows (the rows left by the
%% killed processes are real entries) and, with those deleted, every agent is admitted.
kill_churn_leaves_the_counters_equal_to_the_rows_test_() ->
    {timeout, 60, fun() -> with_store([{guardian_hold_max, 1000}], fun churn/0) end}.

churn() ->
    Spawn = fun(I) ->
                A = <<"churn-", (integer_to_binary(I))/binary>>,
                Origin = #{peer => iolist_to_binary(["10.30.", integer_to_list(I), ".1"])},
                spawn(fun() -> churn_loop(A, Origin) end)
            end,
    %% a repairer runs all the while, as the upstream process's tick would: a repair that meets live
    %% admits and deletes (and the gate they step aside for) must leave the counters right
    Repairer = spawn(fun() -> repair_loop() end),
    Ws = churn_kill(Spawn, [Spawn(I) || I <- lists:seq(1, 16)], erlang:monotonic_time(millisecond) + 2000),
    ok = wait_all_dead(Ws),
    %% the repairer is gone before the last settle: one still mid-repair holds the gate and that
    %% settle would be told `deferred', as designed
    Repairer ! stop,
    ok = wait_dead(Repairer),
    _ = yuzu_gw_guardian_store:settle(),
    ?assertEqual(clean, yuzu_gw_guardian_store:settle()),
    assert_counters_match_rows(),
    %% the rows the killed processes left are real entries (the node cap may be reached by them):
    %% delete them, and every agent is admitted
    [ok = yuzu_gw_guardian_store:delete(maps:get(seq, E)) || E <- yuzu_gw_guardian_store:scan()],
    assert_counters_match_rows(),
    ?assertEqual(#{count => 0, bytes => 0}, yuzu_gw_guardian_store:counts()),
    [?assertMatch({ok, _}, yuzu_gw_guardian_store:admit(<<"churn-", (integer_to_binary(I))/binary>>,
                                                       frame(I), #{peer => <<"10.31.0.1">>}, 0))
     || I <- lists:seq(1, 16)],
    assert_counters_match_rows().

repair_loop() ->
    receive stop -> ok
    after 2 -> _ = yuzu_gw_guardian_store:settle(), repair_loop()
    end.

churn_loop(A, Origin) ->
    case yuzu_gw_guardian_store:admit(A, frame(1), Origin, 0) of
        {ok, Seq} -> ok = yuzu_gw_guardian_store:delete(Seq);
        _         -> ok
    end,
    churn_loop(A, Origin).

churn_kill(Spawn, Pids, Deadline) ->
    timer:sleep(1),
    [exit(P, kill) || P <- Pids],
    case erlang:monotonic_time(millisecond) >= Deadline of
        true  -> Pids;
        false -> Pids ++ churn_kill(Spawn, [Spawn(I) || I <- lists:seq(1, length(Pids))], Deadline)
    end.

wait_all_dead(Pids) ->
    case [P || P <- Pids, is_process_alive(P)] of
        []   -> ok;
        Live -> timer:sleep(5), wait_all_dead(Live)
    end.
