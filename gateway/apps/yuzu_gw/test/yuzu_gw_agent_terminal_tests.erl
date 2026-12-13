%%%-------------------------------------------------------------------
%%% @doc Every dispatch an agent process receives is answered with a terminal
%%% the router counts (governance Gate 3, finding B).
%%%
%%% The router ends a fan-out, and so the SendCommand stream the server holds a
%%% forwarding worker for (one per batch of up to 1000 agents), when every
%%% dispatched agent has sent it a `fanout_terminal'; an agent that never does
%%% holds the batch for the router's timeout (300 s by default). These tests
%%% drive the REAL router (yuzu_gw_router:send_command/3 from the test process,
%%% which is the fan-out's caller) against REAL agent processes registered in
%%% the REAL registry, with a fan-out timeout of 30 s, and require the
%%% fan-out to complete with `timed_out => 0' within a few seconds:
%%%
%%%   - a dispatch to an agent still `connecting' is answered not_connected AND
%%%     counted;
%%%   - a dispatch still queued when the agent process stops (its stream closed
%%%     first) is answered agent_disconnected AND counted;
%%%   - a re-sent command id already pending on the agent (the server's
%%%     outbox re-drives a stable id) is not sent to the agent again: its
%%%     fan-out joins the waiters, and every waiter gets the later frames and
%%%     its own terminal, including when the first fan-out's caller is dead;
%%%   - an agent that stops answers every waiter of every pending command;
%%%   - past 8 live waiters a re-send is refused (duplicate_command_id) and
%%%     counted; a dead waiter does not hold a place;
%%%   - an agent listed twice in one request is dispatched once.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_agent_terminal_tests).
-include_lib("eunit/include/eunit.hrl").

%% Far below the fan-out timeout the tests set (30 s): a fan-out that only
%% completes by timing out fails here.
-define(WAIT_MS, 5000).

terminal_test_() ->
    {setup,
     fun setup/0,
     fun cleanup/1,
     fun(_) ->
        %% eunit's 5 s default would cancel a test before its own waits fail
        [{timeout, 30, {Name, Test}} || {Name, Test} <-
            [{"connecting: the not_connected answer is counted as the agent's terminal",
              fun connecting_dispatch_is_counted/0},
             {"a dispatch queued behind the stream's close is answered and counted",
              fun queued_dispatch_at_stop_is_counted/0},
             {"a re-sent command id joins the waiters; each gets the answer and a terminal",
              fun redrive_joins_waiters/0},
             {"a re-send whose first caller is dead still gets the answer",
              fun redrive_with_first_caller_dead/0},
             {"a stopping agent answers every waiter",
              fun stop_answers_every_waiter/0},
             {"past 8 live waiters a re-send is refused and counted",
              fun waiters_are_bounded/0},
             {"an agent listed twice in one request is dispatched once",
              fun repeated_agent_id_is_dispatched_once/0}]]
     end}.

setup() ->
    yuzu_gw_test_registry:ensure(),
    catch meck:unload(yuzu_gw_upstream),
    catch meck:unload(telemetry),
    %% As yuzu_gw_agent_tests: a leaked real upstream would coexist with the stub.
    ?assertEqual(undefined, whereis(yuzu_gw_upstream)),
    meck:new(yuzu_gw_upstream, [non_strict, no_link]),
    meck:expect(yuzu_gw_upstream, notify_stream_status, fun(_, _, _, _, _) -> ok end),
    meck:new(telemetry, [passthrough, no_link]),
    meck:expect(telemetry, execute, fun(_, _, _) -> ok end),
    %% A router left by an earlier module (or an impostor under its name) is
    %% replaced. If a supervisor restarted one under the name meanwhile, that
    %% one is a real router too and is used, and left running.
    stop_named(yuzu_gw_router),
    case yuzu_gw_router:start_link() of
        {ok, Router} ->
            unlink(Router),
            {started, Router};
        {error, {already_started, Router}} ->
            {adopted, Router}
    end.

cleanup({Owned, Router}) ->
    %% Only the router this module started; whatever holds the name now is
    %% compared, not assumed (the #336 canonical-name rule).
    case {Owned, whereis(yuzu_gw_router)} of
        {started, Router} -> gen_server:stop(Router, shutdown, 5000);
        _                 -> ok
    end,
    meck:unload([yuzu_gw_upstream, telemetry]),
    ok.

%%%===================================================================
%%% Tests
%%%===================================================================

connecting_dispatch_is_counted() ->
    {Pid, AgentId} = start_agent(<<"term-conn-1">>, undefined),
    try
        Ref = send([AgentId], <<"c-conn">>),
        ?assertEqual({error, not_connected}, answer(Ref, AgentId)),
        ?assertMatch(#{targets := 1, received := 1, timed_out := 0}, complete(Ref))
    after
        stop_agent(Pid)
    end.

queued_dispatch_at_stop_is_counted() ->
    {Pid, AgentId} = start_agent(<<"term-stop-1">>, self()),
    Mon = monitor(process, Pid),
    %% Held still, the agent takes the stream's close first and the dispatch
    %% after it: entering `disconnected' stops the process with the dispatch
    %% still in its mailbox.
    ok = sys:suspend(Pid),
    Pid ! stream_closed,
    Ref = send([AgentId], <<"c-stop">>),
    ok = sys:resume(Pid),
    receive {'DOWN', Mon, process, Pid, _} -> ok
    after ?WAIT_MS -> error(agent_did_not_stop)
    end,
    ?assertEqual({error, agent_disconnected}, answer(Ref, AgentId)),
    ?assertMatch(#{targets := 1, received := 1, timed_out := 0}, complete(Ref)),
    receive {send_command, _} -> error(command_sent_to_a_closed_stream)
    after 0 -> ok
    end.

redrive_joins_waiters() ->
    {Pid, AgentId} = start_agent(<<"term-dup-1">>, self()),
    try
        First = send([AgentId], <<"c-dup">>),
        sent(<<"c-dup">>),
        Second = send([AgentId], <<"c-dup">>),
        %% the re-send never reached the agent
        _ = sys:get_state(Pid),
        not_sent(),
        ?assertEqual(1, gen_statem:call(Pid, pending_count)),
        Pid ! {stream_data, #{command_id => <<"c-dup">>, status => 'RUNNING'}},
        Pid ! {stream_data, #{command_id => <<"c-dup">>, status => 'SUCCESS'}},
        [begin
             ?assertMatch({response, #{status := 'RUNNING'}}, answer(Ref, AgentId)),
             ?assertMatch({response, #{status := 'SUCCESS'}}, answer(Ref, AgentId)),
             ?assertMatch(#{targets := 1, received := 1, timed_out := 0}, complete(Ref))
         end || Ref <- [First, Second]],
        no_more(First), no_more(Second)
    after
        stop_agent(Pid)
    end.

redrive_with_first_caller_dead() ->
    {Pid, AgentId} = start_agent(<<"term-dup-2">>, self()),
    try
        _Dead = send_from_dead_caller([AgentId], <<"c-dead">>),
        sent(<<"c-dead">>),
        Second = send([AgentId], <<"c-dead">>),
        _ = sys:get_state(Pid),
        not_sent(),
        Pid ! {stream_data, #{command_id => <<"c-dead">>, status => 'SUCCESS'}},
        ?assertMatch({response, #{status := 'SUCCESS'}}, answer(Second, AgentId)),
        ?assertMatch(#{targets := 1, received := 1, timed_out := 0}, complete(Second)),
        no_more(Second)
    after
        stop_agent(Pid)
    end.

stop_answers_every_waiter() ->
    {Pid, AgentId} = start_agent(<<"term-dup-3">>, self()),
    Mon = monitor(process, Pid),
    First = send([AgentId], <<"c-stop2">>),
    sent(<<"c-stop2">>),
    Second = send([AgentId], <<"c-stop2">>),
    _ = sys:get_state(Pid),
    Pid ! stream_closed,
    receive {'DOWN', Mon, process, Pid, _} -> ok
    after ?WAIT_MS -> error(agent_did_not_stop)
    end,
    [begin
         ?assertEqual({error, agent_disconnected}, answer(Ref, AgentId)),
         ?assertMatch(#{targets := 1, received := 1, timed_out := 0}, complete(Ref))
     end || Ref <- [First, Second]].

waiters_are_bounded() ->
    {Pid, AgentId} = start_agent(<<"term-dup-4">>, self()),
    try
        %% The first caller is dead: its place is freed when the next waiter
        %% joins, so eight LIVE re-sends all join.
        _Dead = send_from_dead_caller([AgentId], <<"c-cap">>),
        sent(<<"c-cap">>),
        Joined = [send([AgentId], <<"c-cap">>) || _ <- lists:seq(1, 8)],
        Refused = send([AgentId], <<"c-cap">>),
        ?assertEqual({error, duplicate_command_id}, answer(Refused, AgentId)),
        ?assertMatch(#{targets := 1, received := 1, timed_out := 0}, complete(Refused)),
        _ = sys:get_state(Pid),
        not_sent(),
        Pid ! {stream_data, #{command_id => <<"c-cap">>, status => 'SUCCESS'}},
        [begin
             ?assertMatch({response, #{status := 'SUCCESS'}}, answer(Ref, AgentId)),
             ?assertMatch(#{targets := 1, received := 1, timed_out := 0}, complete(Ref))
         end || Ref <- Joined]
    after
        stop_agent(Pid)
    end.

repeated_agent_id_is_dispatched_once() ->
    {Pid, AgentId} = start_agent(<<"term-rep-1">>, self()),
    try
        Ref = send([AgentId, AgentId], <<"c-rep">>),
        receive {send_command, #{command_id := <<"c-rep">>}} -> ok
        after ?WAIT_MS -> error(dispatch_not_sent)
        end,
        Pid ! {stream_data, #{command_id => <<"c-rep">>, status => 'SUCCESS'}},
        ?assertMatch({response, _}, answer(Ref, AgentId)),
        ?assertMatch(#{targets := 1, received := 1, timed_out := 0}, complete(Ref)),
        receive
            {send_command, _} -> error(dispatched_twice);
            {command_error, Ref, _, Why} -> error({unexpected_error, Why})
        after 0 -> ok
        end
    after
        stop_agent(Pid)
    end.

%%%===================================================================
%%% Helpers
%%%===================================================================

send(AgentIds, CmdId) ->
    {ok, Ref} = yuzu_gw_router:send_command(AgentIds, #{command_id => CmdId, plugin => <<"svc">>},
                                            #{timeout_seconds => 30}),
    Ref.

%% A fan-out started by a process that has exited by the time this returns.
send_from_dead_caller(AgentIds, CmdId) ->
    Self = self(),
    {Caller, Mon} = spawn_monitor(fun() -> Self ! {sent_ref, self(), send(AgentIds, CmdId)} end),
    Ref = receive {sent_ref, Caller, R} -> R after ?WAIT_MS -> error(no_ref) end,
    receive {'DOWN', Mon, process, Caller, _} -> ok after ?WAIT_MS -> error(caller_alive) end,
    Ref.

sent(CmdId) ->
    receive {send_command, #{command_id := CmdId}} -> ok
    after ?WAIT_MS -> error({not_sent, CmdId})
    end.

not_sent() ->
    receive {send_command, C} -> error({sent_again, C})
    after 0 -> ok
    end.

no_more(Ref) ->
    receive
        {command_response, Ref, _, R} -> error({extra_response, R});
        {command_error, Ref, _, E} -> error({extra_error, E});
        {fanout_complete, Ref, S} -> error({extra_complete, S})
    after 0 -> ok
    end.

answer(Ref, AgentId) ->
    receive
        {command_error, Ref, AgentId, Why} -> {error, Why};
        {command_response, Ref, AgentId, Response} -> {response, Response}
    after ?WAIT_MS ->
        error(no_answer)
    end.

complete(Ref) ->
    receive {fanout_complete, Ref, Summary} -> Summary
    after ?WAIT_MS -> error(fanout_not_complete)
    end.

start_agent(AgentId, StreamPid) ->
    Args = #{agent_id   => AgentId,
             session_id => <<"sess-", AgentId/binary>>,
             stream_pid => StreamPid,
             agent_info => #{plugins => [#{name => <<"svc">>}]},
             peer_addr  => <<"127.0.0.1">>},
    {ok, Pid} = yuzu_gw_agent:start_link(Args),
    unlink(Pid),
    {Pid, AgentId}.

stop_agent(Pid) ->
    Mon = monitor(process, Pid),
    yuzu_gw_agent:disconnect(Pid),
    receive {'DOWN', Mon, process, Pid, _} -> ok
    after ?WAIT_MS -> error({agent_still_alive, Pid})
    end.

stop_named(Name) ->
    case whereis(Name) of
        undefined ->
            ok;
        Pid ->
            Mon = monitor(process, Pid),
            catch unlink(Pid),
            exit(Pid, kill),
            receive {'DOWN', Mon, process, Pid, _} -> ok end
    end.
