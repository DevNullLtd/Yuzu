%%%-------------------------------------------------------------------
%%% @doc EUnit tests of the gateway's acknowledgement of Guardian reports: the
%%% `__guard__' `ack' command an agent that marked its frame `ack1' is sent once the
%%% server answered `acknowledged = true'.
%%%
%%% The upstream process is real, its client mocked as in the forward tests; the
%%% agent's session is a spy that hands the test every ack it is cast, or (for the
%%% session tests) a real yuzu_gw_agent with the test as its stream.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_guardian_ack_tests).
-include_lib("eunit/include/eunit.hrl").

-export([mock_unary/5, handle_telemetry/4]).

-define(CNT, yuzu_gw_gack_counters).
-define(SESSIONS, yuzu_gw_gack_sessions).
-define(KEYS, [upstream_idle_probe]).
%% The vector the agent's C++ twin pins too: the first 16 bytes of SHA-256.
-define(VECTOR, <<"guardian-ack-vector-1">>).
-define(VECTOR_HEX, <<"eb09015fef9aa47f3d51120d45a360d3">>).

%%%===================================================================
%%% The pure part
%%%===================================================================

ref_vector_test() ->
    ?assertEqual({ok, binary:decode_hex(?VECTOR_HEX)},
                 yuzu_gw_guardian_signal:ack_ref(marked(?VECTOR))).

%% The frame as the gateway really holds it: decoded from the agent's wire bytes.
ref_from_the_decoded_wire_frame_test() ->
    Bin = agent_pb:encode_msg(marked(?VECTOR), 'yuzu.agent.v1.CommandResponse'),
    Frame = agent_pb:decode_msg(Bin, 'yuzu.agent.v1.CommandResponse'),
    ?assertEqual({ok, binary:decode_hex(?VECTOR_HEX)}, yuzu_gw_guardian_signal:ack_ref(Frame)).

ref_needs_the_marker_test() ->
    ?assertEqual(none, yuzu_gw_guardian_signal:ack_ref(plain(?VECTOR))),
    ?assertEqual(none, yuzu_gw_guardian_signal:ack_ref((plain(?VECTOR))#{output => <<"ack2">>})),
    ?assertEqual(none, yuzu_gw_guardian_signal:ack_ref((plain(?VECTOR))#{output => <<"ack1 ">>})),
    ?assertMatch({ok, _}, yuzu_gw_guardian_signal:ack_ref(#{<<"output">> => <<"ack1">>,
                                                            <<"payload">> => ?VECTOR})).

ack_command_test() ->
    R1 = <<1:128>>,
    R2 = <<2:128>>,
    ?assertMatch(#{command_id := <<"gwg-", _/binary>>, plugin := <<"__guard__">>,
                   action := <<"ack">>, payload := <<R1:16/binary, R2:16/binary>>},
                 yuzu_gw_guardian_signal:ack_command([R1, R2])),
    %% the payload survives the gateway's own encoder, which writes it to the stream
    Cmd = yuzu_gw_guardian_signal:ack_command([R1, R2]),
    Bin = agent_pb:encode_msg(Cmd, 'yuzu.agent.v1.CommandRequest'),
    ?assertEqual(<<R1/binary, R2/binary>>,
                 maps:get(payload, agent_pb:decode_msg(Bin, 'yuzu.agent.v1.CommandRequest'))).

ack_command_is_bounded_test() ->
    Refs = [<<I:128>> || I <- lists:seq(1, 256)],
    ?assertEqual(4096, byte_size(maps:get(payload, yuzu_gw_guardian_signal:ack_command(Refs)))),
    ?assertError({badmatch, false}, yuzu_gw_guardian_signal:ack_command([<<0:128>> | Refs])),
    ?assertError(function_clause, yuzu_gw_guardian_signal:ack_command([])).

%% The node-wide cap: past it a new ref is refused and counted, and a flush frees room.
node_cap_test_() ->
    {setup, fun() -> {ok, _} = application:ensure_all_started(telemetry), counters() end,
     fun uncount/1,
     fun(_) ->
        fun() ->
            Cap = yuzu_gw_guardian_constants:ack_pending_max(),
            %% 128 agents, below the per-command flush, so nothing is sent on the way
            Full = lists:foldl(
                     fun(I, S) ->
                         yuzu_gw_guardian_signal:add_ack(<<"cap-", (integer_to_binary(I rem 128))/binary>>,
                                                         <<I:128>>, S)
                     end, yuzu_gw_guardian_signal:new(), lists:seq(1, Cap)),
            ?assertEqual(Cap, yuzu_gw_guardian_signal:pending_acks(Full)),
            Over = yuzu_gw_guardian_signal:add_ack(<<"cap-x">>, <<0:128>>, Full),
            ?assertEqual(Cap, yuzu_gw_guardian_signal:pending_acks(Over)),
            ?assertEqual(1, count({acks_dropped, node_cap})),
            %% the registry is irrelevant here: with no session every ref is dropped
            Flushed = yuzu_gw_guardian_signal:flush_acks(Over),
            ?assertEqual(0, yuzu_gw_guardian_signal:pending_acks(Flushed)),
            ?assertEqual(Cap, count({acks_dropped, no_session}))
        end
     end}.

%% A full command leaves as the 256th ref is added, with no flush at all.
add_ack_sends_at_256_test_() ->
    {setup,
     fun() ->
         {ok, _} = application:ensure_all_started(telemetry),
         ok = yuzu_gw_test_registry:ensure(),
         ok = meck:new(yuzu_gw_agent, [passthrough, no_link]),
         Test = self(),
         ok = meck:expect(yuzu_gw_agent, guardian_ack,
                          fun(A, R) -> Test ! {acked, A, R}, ok end)
     end,
     fun(_) -> meck:unload(yuzu_gw_agent) end,
     {spawn,
      fun() ->
          Test = self(),
          ok = meck:expect(yuzu_gw_agent, guardian_ack,
                           fun(A, R) -> Test ! {acked, A, R}, ok end),
          Add = fun(I, S) -> yuzu_gw_guardian_signal:add_ack(<<"p">>, <<I:128>>, S) end,
          S255 = lists:foldl(Add, yuzu_gw_guardian_signal:new(), lists:seq(1, 255)),
          ?assertEqual([], casts()),
          ?assertEqual(255, yuzu_gw_guardian_signal:pending_acks(S255)),
          S256 = Add(256, S255),
          ?assertEqual([{<<"p">>, [<<I:128>> || I <- lists:seq(1, 256)]}], casts()),
          ?assertEqual(0, yuzu_gw_guardian_signal:pending_acks(S256))
      end}}.

%% A session that is not streaming yet drops an ack and counts its refs.
not_streaming_states_drop_test_() ->
    {setup,
     fun() -> {ok, _} = application:ensure_all_started(telemetry) end,
     fun(_) -> ok end,
     {spawn,
      fun() ->
          Id = counters(),
          try
              [?assertEqual(keep_state_and_data,
                            yuzu_gw_agent:State(cast, {guardian_ack, [<<1:128>>]}, unused))
               || State <- [registering, recovering, connecting]],
              ?assertEqual(3, count({acks_dropped, not_streaming}))
          after
              uncount(Id)
          end
      end}}.

%%%===================================================================
%%% Upstream to session
%%%===================================================================

upstream_ack_test_() ->
    {foreach,
     fun setup/0,
     fun cleanup/1,
     [{"a delivered marked report is acknowledged to its agent's session",
       fun delivered_is_acked/0},
      {"no ack for an unmarked frame, acknowledged=false, a missing field or an error",
       {timeout, 30, fun nothing_else_is_acked/0}},
      {"the refs of one tick go in one command, in delivery order, never to another agent",
       fun batched_and_never_crossed/0},
      {"an agent reaching 256 refs is flushed at once", {timeout, 30, fun full_batch_goes_at_once/0}},
      {"a tick that faults after the flush does not send the acks again",
       fun faulting_tick_sends_once/0},
      {"an entry gone before its ack is noted is not acknowledged",
       fun gone_entry_is_not_acked/0},
      {"code_change adds the ack fields to a signal state",
       fun code_change_upgrades_the_signal_state/0},
      {"an agent with no session has its refs dropped, not kept",
       fun no_session_drops/0}]}.

delivered_is_acked() ->
    session(<<"ack-a">>),
    fwd(<<"ack-a">>, marked(?VECTOR)),
    await(fun() -> count(delivered) =:= 1 end),
    tick(),
    ?assertEqual([binary:decode_hex(?VECTOR_HEX)], refs_of(<<"ack-a">>)).

nothing_else_is_acked() ->
    session(<<"ack-a">>),
    fwd(<<"ack-a">>, plain(<<"unmarked">>)),
    await(fun() -> count(delivered) =:= 1 end),
    behave(fun(_) -> {ok, #{}, #{}} end),
    fwd(<<"ack-a">>, marked(<<"no field">>)),
    await(fun() -> count(delivered) =:= 2 end),
    behave(fun(_) -> {error, {<<"3">>, <<"bad">>}, #{}} end),
    fwd(<<"ack-a">>, marked(<<"rejected">>)),
    await(fun() -> count(lost) =:= 1 end),
    behave(fun(_) -> {ok, #{acknowledged => false}, #{}} end),
    fwd(<<"ack-a">>, marked(<<"unstored">>)),
    await(fun() -> count(retried) >= 1 end),
    tick(),
    ?assertEqual([], casts()).

batched_and_never_crossed() ->
    session(<<"ack-a">>),
    session(<<"ack-b">>),
    %% no flush until this test asks for one, so both agents' refs wait for the same one
    hold_flush(),
    [fwd(<<"ack-a">>, marked(P)) || P <- [<<"a1">>, <<"a2">>, <<"a3">>]],
    fwd(<<"ack-b">>, marked(<<"b1">>)),
    await(fun() -> count(delivered) =:= 4 end),
    _ = yuzu_gw_upstream:circuit_state(),
    ?assertEqual([], casts()),
    release_flush(),
    tick(),
    Casts = casts(),
    ?assertEqual(2, length(Casts)),
    ?assertEqual([ref(<<"a1">>), ref(<<"a2">>), ref(<<"a3">>)],
                 proplists:get_value(<<"ack-a">>, Casts)),
    ?assertEqual([ref(<<"b1">>)], proplists:get_value(<<"ack-b">>, Casts)).

full_batch_goes_at_once() ->
    session(<<"ack-a">>),
    hold_flush(),
    [fwd(<<"ack-a">>, marked(<<I:32>>)) || I <- lists:seq(1, 300)],
    await(fun() -> count(delivered) =:= 300 end),
    _ = yuzu_gw_upstream:circuit_state(),
    %% the full command left on its own, before any flush
    [{<<"ack-a">>, First}] = casts(),
    ?assertEqual(256, length(First)),
    release_flush(),
    tick(),
    [{<<"ack-a">>, Rest}] = casts(),
    ?assertEqual([ref(<<I:32>>) || I <- lists:seq(1, 300)], First ++ Rest).

%% A tick that faults after the acks were sent does not send them again.
faulting_tick_sends_once() ->
    session(<<"ack-a">>),
    hold_flush(),
    fwd(<<"ack-a">>, marked(<<"once">>)),
    await(fun() -> count(delivered) =:= 1 end),
    ok = meck:new(yuzu_gw_guardian_store, [passthrough, no_link]),
    ok = meck:expect(yuzu_gw_guardian_store, asked_count, fun() -> error(boom) end),
    try
        release_flush(),
        tick(),
        tick(),
        ?assertEqual([{<<"ack-a">>, [ref(<<"once">>)]}], casts())
    after
        meck:unload(yuzu_gw_guardian_store)
    end.

%% The held entry is gone by the time the ack is noted: nothing to name, nothing sent.
gone_entry_is_not_acked() ->
    session(<<"ack-a">>),
    ok = meck:new(yuzu_gw_guardian_store, [passthrough, no_link]),
    ok = meck:expect(yuzu_gw_guardian_store, frame, fun(_) -> gone end),
    try
        fwd(<<"ack-a">>, marked(<<"gone">>)),
        await(fun() -> count(delivered) =:= 1 end),
        tick(),
        ?assertEqual([], casts()),
        ?assert(meck:called(yuzu_gw_guardian_store, frame, '_'))
    after
        meck:unload(yuzu_gw_guardian_store)
    end.

%% A signal state without the ack fields gets them in place, and then acknowledges.
code_change_upgrades_the_signal_state() ->
    session(<<"ack-a">>),
    ok = sys:suspend(yuzu_gw_upstream),
    _ = sys:replace_state(yuzu_gw_upstream,
                          fun(S) ->
                              list_to_tuple([old_signal_state(E) || E <- tuple_to_list(S)])
                          end),
    ok = sys:change_code(yuzu_gw_upstream, yuzu_gw_upstream, undefined, []),
    ok = sys:resume(yuzu_gw_upstream),
    fwd(<<"ack-a">>, marked(?VECTOR)),
    await(fun() -> count(delivered) =:= 1 end),
    tick(),
    ?assertEqual([binary:decode_hex(?VECTOR_HEX)], refs_of(<<"ack-a">>)).

old_signal_state(E) when is_tuple(E), element(1, E) =:= sig ->
    {sig, #{}, #{}, undefined};
old_signal_state(E) ->
    E.

no_session_drops() ->
    fwd(<<"ack-gone">>, marked(<<"x">>)),
    await(fun() -> count(delivered) =:= 1 end),
    tick(),
    await(fun() -> count({acks_dropped, no_session}) =:= 1 end),
    session(<<"ack-gone">>),
    tick(),
    ?assertEqual([], casts()).

%%%===================================================================
%%% The session process
%%%===================================================================

session_ack_test_() ->
    {setup,
     fun session_setup/0,
     fun session_cleanup/1,
     fun(_) ->
        [{"a streaming session writes the ack command to its stream",
          {timeout, 30, fun streaming_writes_the_ack/0}},
         {"a session with no stream yet drops it and counts the refs",
          {timeout, 30, fun not_streaming_drops/0}}]
     end}.

streaming_writes_the_ack() ->
    Pid = start_agent(<<"ack-sess-1">>, self()),
    ?assertEqual(ok, yuzu_gw_agent:guardian_ack(<<"ack-sess-1">>, [<<1:128>>, <<2:128>>])),
    receive
        {send_command, Cmd} ->
            ?assertMatch(#{plugin := <<"__guard__">>, action := <<"ack">>,
                           payload := <<1:128, 2:128>>}, Cmd)
    after 5000 -> error(no_command)
    end,
    %% counted by the session after the send
    await(fun() -> count(acks_sent) =:= 2 end),
    stop_agent(Pid).

not_streaming_drops() ->
    Pid = start_agent(<<"ack-sess-2">>, undefined),
    ?assertEqual(ok, yuzu_gw_agent:guardian_ack(<<"ack-sess-2">>, [<<1:128>>])),
    await(fun() -> count({acks_dropped, not_streaming}) =:= 1 end),
    ?assert(is_process_alive(Pid)),
    ?assertEqual({error, no_session}, yuzu_gw_agent:guardian_ack(<<"ack-nobody">>, [<<1:128>>])),
    stop_agent(Pid).

%%%===================================================================
%%% Fixtures and helpers
%%%===================================================================

plain(Payload) ->
    #{plugin => <<"__guard__">>, action => <<"event">>, payload => Payload}.

marked(Payload) ->
    (plain(Payload))#{output => <<"ack1">>}.

ref(Payload) ->
    <<Ref:16/binary, _/binary>> = crypto:hash(sha256, Payload),
    Ref.

counters() ->
    ?CNT = ets:new(?CNT, [named_table, public, set]),
    Id = {?MODULE, erlang:unique_integer([positive])},
    ok = telemetry:attach_many(Id, [[yuzu, gw, guardian, E]
                                    || E <- [forward_delivered, forward_lost, forward_retried,
                                             acks_sent, acks_dropped]],
                               fun ?MODULE:handle_telemetry/4, undefined),
    Id.

uncount(Id) ->
    telemetry:detach(Id),
    ets:delete(?CNT).

handle_telemetry([yuzu, gw, guardian, Name], #{count := N}, Meta, _) ->
    Key = case Name of
              forward_delivered -> delivered;
              forward_lost      -> lost;
              forward_retried   -> retried;
              acks_sent         -> acks_sent;
              acks_dropped      -> {acks_dropped, maps:get(reason, Meta)}
          end,
    _ = ets:update_counter(?CNT, Key, N, {Key, 0}),
    ok.

count(Key) ->
    case ets:lookup(?CNT, Key) of
        [{_, N}] -> N;
        [] -> 0
    end.

setup() ->
    {ok, _} = application:ensure_all_started(telemetry),
    ok = yuzu_gw_test_registry:ensure(),
    catch meck:unload(yuzu_grpc_client),
    [application:unset_env(yuzu_gw, K) || K <- ?KEYS],
    application:set_env(yuzu_gw, upstream_idle_probe, false),
    persistent_term:put({?MODULE, behavior}, fun(_) -> {ok, #{acknowledged => true}, #{}} end),
    meck:new(yuzu_grpc_client, [non_strict, no_link]),
    meck:expect(yuzu_grpc_client, unary, fun ?MODULE:mock_unary/5),
    Test = self(),
    Owner = spawn(fun() ->
        yuzu_gw_guardian_store:delete_table(),
        ok = yuzu_gw_guardian_store:ensure_table(),
        Test ! {owner_ready, self()},
        receive stop -> ok end
    end),
    receive {owner_ready, Owner} -> ok after 5000 -> error(owner_not_ready) end,
    Id = counters(),
    ?SESSIONS = ets:new(?SESSIONS, [named_table, public, bag]),
    ?assertEqual(undefined, whereis(yuzu_gw_upstream)),
    {ok, Upstream} = yuzu_gw_upstream:start_link(),
    unlink(Upstream),
    #{owner => Owner, handler => Id, upstream => Upstream}.

cleanup(#{owner := Owner, handler := Id, upstream := Upstream}) ->
    catch meck:unload(yuzu_gw_guardian_signal),
    gen_server:stop(Upstream, shutdown, 5000),
    [begin ok = yuzu_gw_registry:deregister_agent(A), P ! stop end
     || {A, P} <- ets:tab2list(?SESSIONS)],
    _ = casts(),
    ets:delete(?SESSIONS),
    meck:unload(yuzu_grpc_client),
    MRef = monitor(process, Owner),
    Owner ! stop,
    receive {'DOWN', MRef, process, Owner, _} -> ok after 5000 -> ok end,
    yuzu_gw_guardian_store:delete_table(),
    uncount(Id),
    persistent_term:erase({?MODULE, behavior}),
    [application:unset_env(yuzu_gw, K) || K <- ?KEYS],
    ok.

mock_unary(_Metadata, _Path, _Request, _Def, _Opts) ->
    (persistent_term:get({?MODULE, behavior}))(forward).

behave(Fun) ->
    persistent_term:put({?MODULE, behavior}, Fun).

%% A live session for Agent: it hands the test every ack it is cast.
session(Agent) ->
    Test = self(),
    Pid = spawn(fun() -> spy(Test, Agent) end),
    ok = yuzu_gw_registry:register_agent(Agent, Pid, <<"s-", Agent/binary>>, [], <<>>),
    true = ets:insert(?SESSIONS, {Agent, Pid}),
    Pid.

spy(Test, Agent) ->
    receive
        {'$gen_cast', {guardian_ack, Refs}} ->
            Test ! {acked, Agent, Refs},
            spy(Test, Agent);
        stop ->
            ok
    end.

fwd(Agent, Frame) ->
    ok = yuzu_gw_upstream:forward_guardian_message(Agent, Frame).

%% One more Guardian tick, and every message sent before it handled.
tick() ->
    yuzu_gw_upstream ! guardian_tick,
    _ = yuzu_gw_upstream:circuit_state(),
    ok.

%% Every ack cast so far, in order, as {Agent, Refs}.
casts() ->
    receive {acked, A, R} -> [{A, R} | casts()]
    after 100 -> [] end.

refs_of(Agent) ->
    lists:append([R || {A, R} <- casts(), A =:= Agent]).

%% The upstream's flush does nothing until release_flush/0: the refs wait for it.
hold_flush() ->
    ok = meck:new(yuzu_gw_guardian_signal, [passthrough, no_link]),
    ok = meck:expect(yuzu_gw_guardian_signal, flush_acks, fun(S) -> S end).

release_flush() ->
    meck:unload(yuzu_gw_guardian_signal).

await(Pred) -> await(Pred, 10000).
await(Pred, Left) ->
    case Pred() of
        true -> ok;
        false when Left > 0 -> timer:sleep(5), await(Pred, Left - 5);
        false -> error(condition_not_met)
    end.

session_setup() ->
    {ok, _} = application:ensure_all_started(telemetry),
    ok = yuzu_gw_test_registry:ensure(),
    ?assertEqual(undefined, whereis(yuzu_gw_upstream)),
    catch meck:unload(yuzu_gw_upstream),
    meck:new(yuzu_gw_upstream, [non_strict, no_link]),
    meck:expect(yuzu_gw_upstream, notify_stream_status, fun(_, _, _, _, _) -> ok end),
    counters().

session_cleanup(Id) ->
    meck:unload(yuzu_gw_upstream),
    uncount(Id),
    ok.

start_agent(AgentId, StreamPid) ->
    {ok, Pid} = yuzu_gw_agent:start_link(#{agent_id   => AgentId,
                                          session_id => <<"sess-", AgentId/binary>>,
                                          stream_pid => StreamPid,
                                          agent_info => #{plugins => []},
                                          peer_addr  => <<"127.0.0.1">>}),
    unlink(Pid),
    Pid.

stop_agent(Pid) ->
    Mon = monitor(process, Pid),
    yuzu_gw_agent:disconnect(Pid),
    receive {'DOWN', Mon, process, Pid, _} -> ok
    after 5000 -> error({agent_still_alive, Pid})
    end.
