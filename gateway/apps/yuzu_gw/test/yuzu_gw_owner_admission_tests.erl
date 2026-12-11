%%%-------------------------------------------------------------------
%%% @doc Owner starts under a backlog (agent supervisor throughput and the
%%% bound on starts in flight).
%%%
%%% Two groups.
%%%
%%% `bounds': yuzu_gw_owner_admission alone (its tables, no process): the bound
%%% on starts in flight, the sweep of old records whose handler is dead (never
%%% one whose handler is alive, and finished by the next sweep when cut short),
%%% the claim of a row against its removal, and that a missing table bounds
%%% nothing.
%%%
%%% `gateway': the whole application (no listeners, no upstream channel, the
%%% upstream RPCs a mocked yuzu_grpc_client:unary/5), with the agent
%%% supervisor or the registry held back to make a backlog:
%%%   - a start costs the supervisor the same number of reductions whatever
%%%     is queued behind it, and the owner is its linked, restarted child;
%%%   - an owner whose Subscribe stream died while its start request waited
%%%     registers nothing and announces nothing;
%%%   - a heartbeat is admitted while its session's owner is still being
%%%     started, on the connection of the Subscribe stream only;
%%%   - Register is refused UNAVAILABLE, with no upstream call, while the
%%%     starts in flight are at the bound, for as long as their handlers wait;
%%%   - a start whose handler died admits no heartbeat, and a start in flight
%%%     holds a slot of its connection's session cap;
%%%   - the caller of a start is handed the process that registered;
%%%   - the registry ignores the 'DOWN' of a process whose monitor it dropped.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_owner_admission_tests).
-include_lib("eunit/include/eunit.hrl").
-include("yuzu_grpc.hrl").

-define(TAB, yuzu_gw_owner_admission_tests_tab).
-define(BOUND_KEYS, [owner_start_backlog_max, register_retry_hint_ms]).
-define(ENV_KEYS, [allow_no_upstream, allow_no_listeners, prometheus_port, health_port,
                   grpc_listeners, shutdown_flush_budget_ms, upstream_client,
                   agent_restart_intensity, agent_restart_period_s | ?BOUND_KEYS]).
-define(PROMPT_MS, 5000).
-define(CTX_KEY, {?MODULE, conn_key}).

%%%===================================================================
%%% bounds: the module alone
%%%===================================================================

bounds_test_() ->
    {foreach,
     fun bounds_setup/0,
     fun bounds_cleanup/1,
     [{"starts in flight are counted and refuse a Register at the bound",
       fun backlog_bound/0},
      {"a start record nobody removed is swept when the bound is met",
       fun stale_records_are_swept/0},
      {"a stale record is swept with the bound switched off, and below the bound",
       fun stale_records_are_swept_without_a_bound/0},
      {"a swept record takes the row of an owner that never ran, and no other row",
       fun swept_record_takes_its_unstarted_row/0},
      {"the start record is written before the owner-table row",
       fun record_is_written_before_the_row/0},
      {"a bound of 0 bounds nothing",
       fun zero_is_unbounded/0},
      {"an unusable bound reads as the default, 4000, at every Register",
       fun invalid_bound_reads_as_the_default/0},
      {"the record of a start in flight names its session's connection",
       fun in_flight_session_lookup/0},
      {"a record whose handler is alive is never swept, whatever its age",
       fun live_handler_record_is_not_swept/0},
      {"a start whose handler is dead is not a session in flight",
       fun in_flight_needs_a_live_handler/0},
      {"the starts in flight on a connection are listed for the session cap",
       fun starts_on_connection_lists_live_starts/0},
      {"a sweep cut short after the row is finished by the next one",
       fun sweep_cut_short_is_finished_by_the_next/0},
      {"an owner whose row was removed before it claimed it does not register",
       fun owner_does_not_register_a_removed_row/0},
      {"an owner started late after a sweep cut short removes the session entry it left",
       fun late_owner_finishes_a_sweep_cut_short/0},
      {"an owner that finds its row removed is counted as a stale start",
       fun owner_without_a_row_is_counted/0},
      {"an unusable setting is checked by the call that creates the table only",
       fun settings_are_checked_once/0},
      {"without the tables nothing is bounded and nothing crashes",
       fun no_tables/0}]}.

bounds_setup() ->
    Prev = [{K, application:get_env(yuzu_gw, K)} || K <- ?BOUND_KEYS],
    [application:unset_env(yuzu_gw, K) || K <- ?BOUND_KEYS],
    ok = yuzu_gw_owner_admission:ensure_tables(),
    clear_tables(),
    Prev.

bounds_cleanup(Prev) ->
    clear_tables(),
    [case V of
         undefined  -> application:unset_env(yuzu_gw, K);
         {ok, Val}  -> application:set_env(yuzu_gw, K, Val)
     end || {K, V} <- Prev],
    ok.

clear_tables() ->
    catch ets:delete_all_objects(yuzu_gw_owner_starts),
    catch ets:delete_all_objects(yuzu_gw_owner_start_conns),
    ok.

%% A start recorded by a handler that has since ended (its stream closed).
begin_as_dead(Key, SessionId, ConnKey) ->
    {Pid, MRef} = spawn_monitor(
                    fun() ->
                            ok = yuzu_gw_owner_admission:start_begin(Key, SessionId, ConnKey,
                                                                     <<"oa-agent">>)
                    end),
    receive {'DOWN', MRef, process, Pid, normal} -> ok after 5000 -> error(handler_did_not_end) end.

%% Run Fun with the three named tables out of the way (renamed, not deleted:
%% in a full run another module's fixture may own them), then put them back.
without_tables(Fun) ->
    Tabs = [yuzu_gw_owner_starts, yuzu_gw_owner_start_conns, yuzu_gw_owner_sessions],
    Moved = [{T, ets:rename(T, list_to_atom(atom_to_list(T) ++ "_set_aside"))}
             || T <- Tabs, ets:whereis(T) =/= undefined],
    try
        [?assertEqual(undefined, ets:whereis(T)) || T <- Tabs],
        Fun()
    after
        [catch ets:delete(T) || T <- Tabs],
        [T = ets:rename(Aside, T) || {T, Aside} <- Moved]
    end.

backlog_bound() ->
    application:set_env(yuzu_gw, owner_start_backlog_max, 2),
    K1 = make_ref(), K2 = make_ref(),
    ?assertEqual(0, yuzu_gw_owner_admission:backlog()),
    ?assertEqual(ok, yuzu_gw_owner_admission:register_admission()),
    ok = yuzu_gw_owner_admission:start_begin(K1, <<"s1">>, conn_a, <<"oa-agent">>),
    ?assertEqual(ok, yuzu_gw_owner_admission:register_admission()),
    ok = yuzu_gw_owner_admission:start_begin(K2, <<"s2">>, conn_b, <<"oa-agent">>),
    ?assertEqual(2, yuzu_gw_owner_admission:backlog()),
    ?assertEqual({busy, owner_start_backlog},
                 yuzu_gw_owner_admission:register_admission()),
    %% Done twice: the owner and the Subscribe handler both say so.
    ok = yuzu_gw_owner_admission:start_done(K1),
    ok = yuzu_gw_owner_admission:start_done(K1),
    ?assertEqual(1, yuzu_gw_owner_admission:backlog()),
    ?assertEqual(ok, yuzu_gw_owner_admission:register_admission()),
    ok = yuzu_gw_owner_admission:start_done(K2),
    ok = yuzu_gw_owner_admission:start_done(undefined),
    ?assertEqual(0, yuzu_gw_owner_admission:backlog()).

stale_records_are_swept() ->
    application:set_env(yuzu_gw, owner_start_backlog_max, 1),
    Old = make_ref(),
    ok = begin_as_dead(Old, <<"s1">>, conn_a),
    %% Younger than the stale age: it holds the bound.
    ok = yuzu_gw_owner_admission:age_start(Old, 60000),
    ?assertEqual({busy, owner_start_backlog},
                 yuzu_gw_owner_admission:register_admission()),
    %% Older, and its handler is dead: the next refusal removes it.
    %% (The sweep runs at most once a second, and the refusal above ran it.)
    ok = yuzu_gw_owner_admission:age_start(Old, 120000),
    timer:sleep(1100),
    ?assertEqual(ok, yuzu_gw_owner_admission:register_admission()),
    ?assertEqual(0, yuzu_gw_owner_admission:backlog()).

stale_records_are_swept_without_a_bound() ->
    %% No bound: nothing is ever refused, so a sweep tied to a refusal never
    %% ran and a left-over record stayed for good. Below a bound likewise.
    Sweep = fun(Max) ->
                    application:set_env(yuzu_gw, owner_start_backlog_max, Max),
                    clear_tables(),
                    Old = make_ref(), Young = make_ref(),
                    ok = begin_as_dead(Old, <<"s1">>, conn_a),
                    ok = yuzu_gw_owner_admission:start_begin(Young, <<"s2">>, conn_b, <<"oa-agent">>),
                    ok = yuzu_gw_owner_admission:age_start(Old, 121000),
                    ok = yuzu_gw_owner_admission:age_start(Young, 60000),
                    %% As if no sweep had run for longer than the idle interval.
                    ok = yuzu_gw_owner_admission:forget_sweeps(),
                    ?assertEqual(ok, yuzu_gw_owner_admission:register_admission()),
                    ?assertEqual(1, yuzu_gw_owner_admission:backlog()),
                    ?assertEqual(error, yuzu_gw_owner_admission:in_flight_session(Old, <<"s1">>)),
                    ?assertEqual({ok, conn_b},
                                 yuzu_gw_owner_admission:in_flight_session(Young, <<"s2">>)),
                    %% And not again at once: the next sweep is an interval away.
                    Again = make_ref(),
                    ok = begin_as_dead(Again, <<"s3">>, conn_a),
                    ok = yuzu_gw_owner_admission:age_start(Again, 121000),
                    ?assertEqual(ok, yuzu_gw_owner_admission:register_admission()),
                    ?assertEqual(2, yuzu_gw_owner_admission:backlog())
            end,
    Sweep(0),
    Sweep(1000).

swept_record_takes_its_unstarted_row() ->
    ok = yuzu_gw_agent_sup:ensure_owner_table(),
    Args = fun(Sid) -> #{agent_id => <<"oa-sweep">>, session_id => Sid, stream_pid => self(),
                         agent_info => #{}, peer_addr => <<"p">>, register_req => #{}}
           end,
    Unstarted = make_ref(), Started = make_ref(),
    try
        ok = begin_as_dead(Unstarted, <<"su">>, conn_a),
        ok = yuzu_gw_agent_sup:owner_insert(Unstarted, Args(<<"su">>)),
        ok = begin_as_dead(Started, <<"ss">>, conn_a),
        ok = yuzu_gw_agent_sup:owner_insert(Started, Args(<<"ss">>)),
        %% An owner ran for the second row: it has a stream home.
        ok = yuzu_gw_agent_sup:owner_set(Started, [{home, <<"h">>}, {pid, self()}]),
        ok = yuzu_gw_owner_admission:age_start(Unstarted, 121000),
        ok = yuzu_gw_owner_admission:age_start(Started, 121000),
        ok = yuzu_gw_owner_admission:sweep_now(),
        ?assertEqual(0, yuzu_gw_owner_admission:backlog()),
        ?assertEqual(none, yuzu_gw_agent_sup:owner_row(Unstarted)),
        ?assertMatch({ok, #{home := <<"h">>}}, yuzu_gw_agent_sup:owner_row(Started))
    after
        yuzu_gw_agent_sup:owner_delete(Unstarted),
        yuzu_gw_agent_sup:owner_delete(Started)
    end.

%% The Subscribe handler is stopped by an exit signal when its stream ends, and
%% what it wrote before its request reached the supervisor has no owner to
%% remove it. The record is therefore the first thing written: the sweep of old
%% records finds everything else through it. A start cut short at the record
%% leaves no row.
record_is_written_before_the_row() ->
    ok = yuzu_gw_agent_sup:ensure_owner_table(),
    Info = #{hostname => <<"h">>},
    Seen = ets:new(seen, [public]),
    Rows = ets:info(yuzu_gw_owner_sessions, size),
    ok = meck:new(yuzu_gw_owner_admission, [passthrough, no_link]),
    try
        ok = meck:expect(yuzu_gw_owner_admission, start_begin,
                         fun(Key, _SessionId, _ConnKey, _AgentId) ->
                                 ets:insert(Seen, {at_record, yuzu_gw_agent_sup:owner_row(Key)}),
                                 error(stopped_at_the_record)
                         end),
        ?assertError(stopped_at_the_record,
                     yuzu_gw_agent_sup:start_agent(
                       #{agent_id => <<"oa-order">>, session_id => <<"so">>, stream_pid => self(),
                         agent_info => Info, peer_addr => <<"p">>,
                         register_req => #{info => Info}})),
        ?assertEqual([{at_record, none}], ets:tab2list(Seen)),
        ?assertEqual(Rows, ets:info(yuzu_gw_owner_sessions, size))
    after
        meck:unload(yuzu_gw_owner_admission),
        ets:delete(Seen)
    end.

zero_is_unbounded() ->
    application:set_env(yuzu_gw, owner_start_backlog_max, 0),
    Keys = [begin
                K = make_ref(),
                ?assertEqual(ok, yuzu_gw_owner_admission:start_begin(K, <<"s">>, conn_a, <<"oa-agent">>)),
                K
            end || _ <- lists:seq(1, 200)],
    ?assertEqual(200, yuzu_gw_owner_admission:backlog()),
    ?assertEqual(ok, yuzu_gw_owner_admission:register_admission()),
    [yuzu_gw_owner_admission:start_done(K) || K <- Keys],
    ok.

%% An owner_start_backlog_max that is not an integer in 0..1000000 reads as the
%% default, 4000, each time a Register is checked: with 3999 starts in flight a
%% Register is admitted, with 4000 it is refused. (A value read as 0 would
%% admit at 4000; a read that crashed would fail every Register.) The unset
%% key first: the same bound.
invalid_bound_reads_as_the_default() ->
    [ok = yuzu_gw_owner_admission:start_begin(make_ref(), <<"s">>, conn_a, <<"oa-agent">>)
     || _ <- lists:seq(1, 3999)],
    Check = fun(Setting) ->
                    Last = make_ref(),
                    ?assertEqual({Setting, ok},
                                 {Setting, yuzu_gw_owner_admission:register_admission()}),
                    ok = yuzu_gw_owner_admission:start_begin(Last, <<"s">>, conn_a,
                                                             <<"oa-agent">>),
                    ?assertEqual({Setting, {busy, owner_start_backlog}},
                                 {Setting, yuzu_gw_owner_admission:register_admission()}),
                    ?assert(is_integer(yuzu_gw_owner_admission:retry_delay_ms())),
                    ok = yuzu_gw_owner_admission:start_done(Last)
            end,
    Check(unset),
    [begin
         application:set_env(yuzu_gw, owner_start_backlog_max, Bad),
         Check(Bad)
     end || Bad <- [-1, 1000001, 4000.0, "4000", <<"4000">>, not_a_number, undefined,
                    {4000}, [4000]]],
    ok.

in_flight_session_lookup() ->
    K = make_ref(),
    ok = yuzu_gw_owner_admission:start_begin(K, <<"s1">>, conn_a, <<"oa-agent">>),
    ?assertEqual({ok, conn_a}, yuzu_gw_owner_admission:in_flight_session(K, <<"s1">>)),
    ?assertEqual(error, yuzu_gw_owner_admission:in_flight_session(K, <<"other">>)),
    ?assertEqual(error, yuzu_gw_owner_admission:in_flight_session(make_ref(), <<"s1">>)),
    ok = yuzu_gw_owner_admission:start_done(K),
    ?assertEqual(error, yuzu_gw_owner_admission:in_flight_session(K, <<"s1">>)).

%% Without its tables (a caller that never created them) nothing is bounded and
%% nothing crashes. The tables are set aside for the test, so it checks this in
%% a full run too, where an earlier module's fixture has left them behind.
no_tables() ->
    without_tables(
      fun() ->
              K = make_ref(),
              ?assertEqual(ok, yuzu_gw_owner_admission:start_begin(K, <<"s">>, conn_a, <<"a">>)),
              ?assertEqual(0, yuzu_gw_owner_admission:backlog()),
              ?assertEqual(ok, yuzu_gw_owner_admission:register_admission()),
              ?assertEqual(error, yuzu_gw_owner_admission:in_flight_session(K, <<"s">>)),
              ?assertEqual([], yuzu_gw_owner_admission:starts_on_connection(conn_a, <<"b">>)),
              ?assertEqual(ok, yuzu_gw_owner_admission:sweep_now()),
              ?assertEqual(ok, yuzu_gw_owner_admission:start_done(K)),
              ?assertEqual(ok, yuzu_gw_agent_sup:drop_unstarted(K, <<"s">>)),
              ?assertEqual(false, yuzu_gw_agent_sup:owner_claim(K, <<"h">>))
      end).

%% The handler of a start is the process that waits for it (in the supervisor's
%% queue, without a time limit). While it is alive its start is work still to
%% be done, so its record holds the bound however old it is: a sweep by age
%% alone would reopen admission while the supervisor is still held back.
live_handler_record_is_not_swept() ->
    application:set_env(yuzu_gw, owner_start_backlog_max, 1),
    Key = make_ref(),
    ok = yuzu_gw_owner_admission:start_begin(Key, <<"s1">>, conn_a, <<"oa-agent">>),
    ok = yuzu_gw_owner_admission:age_start(Key, 3600000),
    ok = yuzu_gw_owner_admission:forget_sweeps(),
    ?assertEqual({busy, owner_start_backlog}, yuzu_gw_owner_admission:register_admission()),
    ok = yuzu_gw_owner_admission:sweep_now(),
    ?assertEqual(1, yuzu_gw_owner_admission:backlog()),
    ?assertEqual({ok, conn_a}, yuzu_gw_owner_admission:in_flight_session(Key, <<"s1">>)),
    ?assertEqual({busy, owner_start_backlog}, yuzu_gw_owner_admission:register_admission()),
    ok = yuzu_gw_owner_admission:start_done(Key).

%% A record outlives a handler that was stopped before its request reached the
%% supervisor. Nothing holds that session: no heartbeat may be admitted on it.
in_flight_needs_a_live_handler() ->
    Key = make_ref(),
    ok = begin_as_dead(Key, <<"s1">>, conn_a),
    ?assertEqual(1, yuzu_gw_owner_admission:backlog()),
    ?assertEqual(error, yuzu_gw_owner_admission:in_flight_session(Key, <<"s1">>)),
    ok = yuzu_gw_owner_admission:start_done(Key).

starts_on_connection_lists_live_starts() ->
    A = make_ref(), B = make_ref(), C = make_ref(), D = make_ref(),
    Start = fun(Key, Sid, Conn, Agent) ->
                    ok = yuzu_gw_owner_admission:start_begin(Key, Sid, Conn, Agent)
            end,
    Start(A, <<"sa">>, conn_a, <<"agent-a">>),
    Start(B, <<"sb">>, conn_a, <<"agent-b">>),
    Start(C, <<"sc">>, conn_b, <<"agent-c">>),
    ok = begin_as_dead(D, <<"sd">>, conn_a),
    L = fun(Conn, Agent) ->
                lists:sort(yuzu_gw_owner_admission:starts_on_connection(Conn, Agent))
        end,
    %% Other agents' starts on that connection whose handler is alive.
    ?assertEqual([<<"agent-a">>, <<"agent-b">>], L(conn_a, <<"agent-x">>)),
    ?assertEqual([<<"agent-b">>], L(conn_a, <<"agent-a">>)),
    ?assertEqual([<<"agent-c">>], L(conn_b, <<"agent-x">>)),
    ?assertEqual([], L(conn_c, <<"agent-x">>)),
    ?assertEqual([], L(undefined, <<"agent-x">>)),
    %% Decided: gone from the connection with its record.
    ok = yuzu_gw_owner_admission:start_done(A),
    ?assertEqual([<<"agent-b">>], L(conn_a, <<"agent-x">>)),
    [ok = yuzu_gw_owner_admission:start_done(K) || K <- [B, C, D]],
    ?assertEqual(0, ets:info(yuzu_gw_owner_start_conns, size)).

%% The sweep runs in a Register handler, which the transport stops with an
%% exit signal like any other. Stopped after it removed the row and before it
%% removed the row's session entry, it must leave the start record: the record
%% is the only way the next sweep finds what is left.
sweep_cut_short_is_finished_by_the_next() ->
    ok = yuzu_gw_agent_sup:ensure_owner_table(),
    Key = make_ref(), Sid = <<"s-cut">>,
    Args = #{agent_id => <<"oa-cut">>, session_id => Sid, stream_pid => self(),
             agent_info => #{}, peer_addr => <<"p">>, register_req => #{}},
    ok = begin_as_dead(Key, Sid, conn_a),
    ok = yuzu_gw_agent_sup:owner_insert(Key, Args),
    true = ets:insert(yuzu_gw_owner_sessions, {{session, Sid}, Key}),
    ok = yuzu_gw_owner_admission:age_start(Key, 121000),
    Test = self(),
    ok = meck:new(yuzu_gw_agent_sup, [passthrough, no_link]),
    try
        %% The first sweeper is stopped inside the row's removal: the row is
        %% gone, its session entry is not.
        ok = meck:expect(yuzu_gw_agent_sup, drop_unstarted,
                         fun(K, _S) ->
                                 true = ets:delete(yuzu_gw_owner_sessions, K),
                                 Test ! {in_cleanup, self()},
                                 receive never -> ok end
                         end),
        Sweeper = spawn(fun() -> yuzu_gw_owner_admission:sweep_now() end),
        receive {in_cleanup, Sweeper} -> ok after 5000 -> error(sweep_did_not_start) end,
        MRef = monitor(process, Sweeper),
        exit(Sweeper, kill),
        receive {'DOWN', MRef, process, Sweeper, killed} -> ok after 5000 -> error(still_alive) end,
        ?assertEqual(none, yuzu_gw_agent_sup:owner_row(Key)),
        ?assertEqual([{{session, Sid}, Key}], ets:lookup(yuzu_gw_owner_sessions, {session, Sid})),
        %% The record is still there to be found ...
        ?assertEqual(1, yuzu_gw_owner_admission:backlog())
    after
        meck:unload(yuzu_gw_agent_sup)
    end,
    %% ... and the next sweep removes what the first left.
    ok = yuzu_gw_owner_admission:sweep_now(),
    ?assertEqual([], ets:lookup(yuzu_gw_owner_sessions, {session, Sid})),
    ?assertEqual(0, yuzu_gw_owner_admission:backlog()).

%% The removal of a row nobody started and the owner's claim of it cannot both
%% succeed. Here the removal comes between the owner's read of the row and its
%% claim: the owner must not go on to register a session it holds no row for.
owner_does_not_register_a_removed_row() ->
    ok = yuzu_gw_agent_sup:ensure_owner_table(),
    Key = make_ref(), Sid = <<"s-claim">>,
    Args = #{agent_id => <<"oa-claim">>, session_id => Sid, stream_pid => self(),
             agent_info => #{}, peer_addr => <<"p">>, register_req => #{}},
    ok = yuzu_gw_agent_sup:owner_insert(Key, Args),
    Trap = process_flag(trap_exit, false),
    ok = meck:new(yuzu_gw_agent_sup, [passthrough, no_link]),
    try
        ok = meck:expect(yuzu_gw_agent_sup, owner_row,
                         fun(K) ->
                                 Row = meck:passthrough([K]),
                                 ok = yuzu_gw_agent_sup:drop_unstarted(K),
                                 Row
                         end),
        ?assertMatch({ok, recovering, {recover, Key, undefined}, _},
                     yuzu_gw_agent:init(#{owner_key => Key}))
    after
        meck:unload(yuzu_gw_agent_sup),
        process_flag(trap_exit, Trap),
        yuzu_gw_agent_sup:owner_delete(Key)
    end,
    %% The other order: a claimed row is not removed.
    Claimed = make_ref(),
    ok = yuzu_gw_agent_sup:owner_insert(Claimed, Args),
    try
        ?assertEqual(true, yuzu_gw_agent_sup:owner_claim(Claimed, <<"home">>)),
        ok = yuzu_gw_agent_sup:drop_unstarted(Claimed, Sid),
        ?assertMatch({ok, #{home := <<"home">>}}, yuzu_gw_agent_sup:owner_row(Claimed)),
        %% And a row that is gone cannot be claimed.
        ?assertEqual(false, yuzu_gw_agent_sup:owner_claim(make_ref(), <<"home">>))
    after
        yuzu_gw_agent_sup:owner_delete(Claimed)
    end.

%% A sweep is cut short after it removed the row and before it removed the
%% row's session entry, and then the supervisor reaches the request the dead
%% handler left: the owner finds no row and ends, and its cleanup removes the
%% start record. The session entry must go with it. With the record gone no
%% later sweep can find the entry.
late_owner_finishes_a_sweep_cut_short() ->
    ok = yuzu_gw_agent_sup:ensure_owner_table(),
    Key = make_ref(), Sid = <<"s-late">>,
    ok = begin_as_dead(Key, Sid, conn_a),
    %% As the sweep left it: no row, the session entry still there.
    true = ets:insert(yuzu_gw_owner_sessions, {{session, Sid}, Key}),
    Trap = process_flag(trap_exit, false),
    try
        %% The late owner, as the supervisor runs it: init, its first event,
        %% and the normal end that event asks for.
        {ok, recovering, Data, [{next_event, internal, recover}]} =
            yuzu_gw_agent:init(#{owner_key => Key}),
        ?assertEqual({stop, normal}, yuzu_gw_agent:recovering(internal, recover, Data)),
        ok = yuzu_gw_agent:terminate(normal, recovering, Data),
        ?assertEqual([], ets:lookup(yuzu_gw_owner_sessions, {session, Sid})),
        ?assertEqual(0, yuzu_gw_owner_admission:backlog()),
        ?assertEqual(0, ets:info(yuzu_gw_owner_start_conns, size)),
        %% An entry of another start under the same session is not touched.
        Other = make_ref(),
        true = ets:insert(yuzu_gw_owner_sessions, {{session, Sid}, Other}),
        ok = begin_as_dead(Key, Sid, conn_a),
        ok = yuzu_gw_agent_sup:owner_delete(Key),
        ?assertEqual([{{session, Sid}, Other}],
                     ets:lookup(yuzu_gw_owner_sessions, {session, Sid}))
    after
        process_flag(trap_exit, Trap),
        ets:delete(yuzu_gw_owner_sessions, {session, Sid}),
        yuzu_gw_owner_admission:start_done(Key)
    end.

%% An owner that runs after its start record was swept finds no row (or loses
%% the row between its read and its claim) and ends without registering. It is
%% the stale start the owner counts when it finds its stream gone itself, and
%% is counted with it. A restarted owner, whose row has a home, is not one.
owner_without_a_row_is_counted() ->
    {ok, _} = application:ensure_all_started(telemetry),
    ok = yuzu_gw_agent_sup:ensure_owner_table(),
    Test = self(),
    Handler = {?MODULE, make_ref()},
    ok = telemetry:attach(Handler, [yuzu, gw, agent, stale_start],
                          fun(_Event, #{count := N}, _Meta, _) -> Test ! {stale_start, N} end,
                          none),
    Counted = fun Count(Sum) ->
                      receive {stale_start, N} -> Count(Sum + N) after 0 -> Sum end
              end,
    Args = #{agent_id => <<"oa-gone">>, session_id => <<"s-gone">>, stream_pid => self(),
             agent_info => #{}, peer_addr => <<"p">>, register_req => #{}},
    Trap = process_flag(trap_exit, false),
    Lost = make_ref(), Restarted = make_ref(),
    try
        %% No row: the sweep removed it before the owner ran.
        Gone = make_ref(),
        ?assertMatch({ok, recovering, {recover, Gone, undefined}, _},
                     yuzu_gw_agent:init(#{owner_key => Gone})),
        ?assertEqual(1, Counted(0)),
        %% The row removed between the owner's read and its claim.
        ok = yuzu_gw_agent_sup:owner_insert(Lost, Args),
        ok = meck:new(yuzu_gw_agent_sup, [passthrough, no_link]),
        try
            ok = meck:expect(yuzu_gw_agent_sup, owner_row,
                             fun(K) ->
                                     Row = meck:passthrough([K]),
                                     ok = yuzu_gw_agent_sup:drop_unstarted(K),
                                     Row
                             end),
            ?assertMatch({ok, recovering, {recover, Lost, undefined}, _},
                         yuzu_gw_agent:init(#{owner_key => Lost}))
        after
            meck:unload(yuzu_gw_agent_sup)
        end,
        ?assertEqual(1, Counted(0)),
        %% A restart: the row has a home and names the predecessor.
        ok = yuzu_gw_agent_sup:owner_insert(Restarted, Args),
        ok = yuzu_gw_agent_sup:owner_set(Restarted, [{home, <<"h">>}, {pid, self()}]),
        ?assertMatch({ok, recovering, {recover, Restarted, _}, _},
                     yuzu_gw_agent:init(#{owner_key => Restarted})),
        ?assertEqual(0, Counted(0))
    after
        telemetry:detach(Handler),
        process_flag(trap_exit, Trap),
        yuzu_gw_agent_sup:owner_delete(Lost),
        yuzu_gw_agent_sup:owner_delete(Restarted)
    end.

%% The two settings are checked (and an unusable value reported) by the call
%% that creates the table, which is the top supervisor's when the gateway
%% starts; the agent supervisor calls ensure_tables/0 again at each of its own
%% starts and must not report the same value again.
settings_are_checked_once() ->
    without_tables(
      fun() ->
              application:set_env(yuzu_gw, owner_start_backlog_max, not_a_number),
              ok = meck:new(yuzu_gw_env, [passthrough, no_link]),
              try
                  ok = yuzu_gw_owner_admission:ensure_tables(),
                  ok = yuzu_gw_owner_admission:ensure_tables(),
                  ok = yuzu_gw_agent_sup:ensure_owner_table(),
                  ?assertEqual(1, meck:num_calls(yuzu_gw_env, env_int,
                                                 [owner_start_backlog_max, '_', '_', '_']))
              after
                  meck:unload(yuzu_gw_env)
              end
      end).

%%%===================================================================
%%% gateway: the application, with a singleton held back
%%%===================================================================

gateway_test_() ->
    {foreach,
     fun setup/0,
     fun cleanup/1,
     [{timeout, 60, {"an owner started through the supervisor is its linked child, reports "
                     "the gen_statem's initial call and is restarted when killed",
                     fun owner_is_a_supervised_child/0}},
      {timeout, 60, {"a start costs the supervisor the same whatever is queued behind it",
                     fun start_cost_does_not_grow_with_the_backlog/0}},
      {timeout, 60, {"an owner whose stream died while its start waited registers nothing",
                     fun stale_start_registers_nothing/0}},
      {timeout, 60, {"a heartbeat is admitted while its session's owner is being started",
                     fun heartbeat_admitted_while_starting/0}},
      {timeout, 60, {"Register is refused UNAVAILABLE, with no upstream call, at the backlog "
                     "bound", fun register_shed_at_the_backlog_bound/0}},
      {timeout, 60, {"the registry ignores the 'DOWN' of a process whose monitor it dropped",
                     fun registry_ignores_a_dropped_monitors_down/0}},
      {timeout, 60, {"a start whose handler still waits holds the bound through a long stall "
                     "and is served afterwards",
                     fun live_start_holds_the_bound_through_a_stall/0}},
      {timeout, 60, {"a handler stopped before its request reached the supervisor admits no "
                     "heartbeat, and the sweep removes what it wrote",
                     fun handler_stopped_before_its_request/0}},
      {timeout, 60, {"a start in flight holds a slot of its connection's session cap",
                     fun start_in_flight_holds_a_connection_slot/0}},
      {timeout, 60, {"the caller of a start is handed the process that registered",
                     fun caller_gets_the_process_that_registered/0}},
      {timeout, 60, {"the Subscribe handler records the start of the session whose "
                     "pending row it took",
                     fun subscribe_records_the_start_it_asks_for/0}},
      {timeout, 60, {"a session that moves on after the registry read the pending rows "
                     "of its connection is still counted",
                     fun count_follows_a_session_on_the_move/0}},
      {timeout, 60, {"a Subscribe that names no pending registration records no start",
                     fun subscribe_without_a_registration_records_nothing/0}},
      {timeout, 60, {"the Subscribe handler has recorded its start when it asks the "
                     "connection's quota, and a refusal there leaves no record",
                     fun start_is_recorded_before_the_quota_is_asked/0}}]}.

setup() ->
    _ = application:stop(yuzu_gw),
    {ok, _} = application:ensure_all_started(telemetry),
    _ = application:load(yuzu_gw),
    Prev = yuzu_gw_test_upstream:save_env(?ENV_KEYS),
    yuzu_gw_test_upstream:stop_upstream(),
    [stop_named(N) || N <- [yuzu_gw_registry, yuzu_gw_agent_sup, yuzu_gw_heartbeat_buffer,
                            yuzu_gw_router, yuzu_gw_upstream_regulator,
                            yuzu_gw_upstream_pressure, yuzu_gw_gauge, yuzu_gw_health,
                            yuzu_gw_cluster_discovery, yuzu_gw_memory_shedder,
                            yuzu_gw_mem_reclaim, yuzu_gw_mgmt_pins, yuzu_gw_sup]],
    application:set_env(yuzu_gw, allow_no_upstream, true),
    application:set_env(yuzu_gw, allow_no_listeners, true),
    application:set_env(yuzu_gw, prometheus_port, 0),
    application:set_env(yuzu_gw, health_port, 0),
    application:set_env(yuzu_gw, grpc_listeners, []),
    application:unset_env(yuzu_gw, upstream_client),
    [application:unset_env(yuzu_gw, K) || K <- [agent_restart_intensity, agent_restart_period_s
                                                | ?BOUND_KEYS]],
    catch meck:unload([yuzu_grpc_client, yuzu_gw_conn]),
    ok = meck:new(yuzu_grpc_client, [non_strict, no_link]),
    %% The connection key of a unary call is read from the ctx (Register).
    ok = meck:new(yuzu_gw_conn, [passthrough, no_link]),
    ok = meck:expect(yuzu_gw_conn, key_from_ctx,
                     fun(Ctx) -> ctx:get(Ctx, ?CTX_KEY, undefined) end),
    catch ets:delete(?TAB),
    ?TAB = ets:new(?TAB, [named_table, public, duplicate_bag]),
    mock(),
    Httpd = httpd_services(),
    Cookie = os:getenv("YUZU_GW_ALLOW_DEFAULT_COOKIE"),
    os:putenv("YUZU_GW_ALLOW_DEFAULT_COOKIE", "1"),
    HandlerId = {?MODULE, make_ref()},
    ok = telemetry:attach_many(HandlerId,
                               [[yuzu, gw, agent, stale_start], [yuzu, gw, register, refused]],
                               fun(Event, _M, Meta, _) ->
                                       catch ets:insert(?TAB, {event, Event,
                                                               maps:get(reason, Meta, none)})
                               end, none),
    {ok, _} = application:ensure_all_started(yuzu_gw),
    clear_tables(),
    {Prev, Httpd, Cookie, HandlerId}.

cleanup({Prev, Httpd0, Cookie, HandlerId}) ->
    telemetry:detach(HandlerId),
    %% A test that failed while it held a process back must not leave it so.
    %% (Stopping the application waits for ever for a supervisor left in
    %% sys:suspend/1, so that is undone here too.)
    [catch erlang:resume_process(P) || {suspended, P} <- catch ets:tab2list(?TAB)],
    catch sys:resume(yuzu_gw_agent_sup, 2000),
    catch sys:resume(yuzu_gw_registry, 2000),
    case Cookie of
        false -> os:unsetenv("YUZU_GW_ALLOW_DEFAULT_COOKIE");
        _     -> os:putenv("YUZU_GW_ALLOW_DEFAULT_COOKIE", Cookie)
    end,
    _ = application:stop(yuzu_gw),
    [catch inets:stop(httpd, P) || P <- httpd_services() -- Httpd0],
    catch telemetry:detach(yuzu_gw_prometheus),
    catch meck:unload([yuzu_grpc_client, yuzu_gw_conn]),
    [catch exit(P, kill) || {proc, P} <- catch ets:tab2list(?TAB)],
    catch ets:delete(?TAB),
    flush(),
    yuzu_gw_test_upstream:restore_env(Prev),
    ok.

%%--------------------------------------------------------------------
%% Cases
%%--------------------------------------------------------------------

owner_is_a_supervised_child() ->
    Id = <<"oa-child">>,
    #{owner := Owner, session := S} = start_with_stream(Id, fun relay_stream/1),
    Sup = whereis(yuzu_gw_agent_sup),
    ?assert(lists:member(Owner, children())),
    {links, Links} = process_info(Owner, links),
    ?assert(lists:member(Sup, Links)),
    %% What yuzu_gw_crash_redact and a crash report read.
    ?assertEqual({yuzu_gw_agent, init, 1}, proc_lib:translate_initial_call(Owner)),
    %% gen_statem reads its parent (for a shutdown) from the first ancestor.
    {dictionary, Dict} = process_info(Owner, dictionary),
    ?assertMatch([yuzu_gw_agent_sup | _], proplists:get_value('$ancestors', Dict)),
    ?assertEqual({ok, Owner}, yuzu_gw_registry:lookup(Id)),
    %% Registered: no longer a start in flight.
    ?assertEqual(0, yuzu_gw_owner_admission:backlog()),
    %% Killed: the supervisor restarts it (transient), and the restarted owner
    %% recovers the session on the stream that is still open.
    exit(Owner, kill),
    ?assertEqual(ok, wait_until(fun() ->
                                        case children() of
                                            [New] when New =/= Owner ->
                                                yuzu_gw_registry:lookup(Id) =:= {ok, New};
                                            _ -> false
                                        end
                                end, ?PROMPT_MS)),
    ?assertEqual(ok, wait_until(fun() -> length(notices(S, 'CONNECTED')) >= 2 end, ?PROMPT_MS)),
    %% A supervisor shutdown still ends the owner through terminate/3: its
    %% DISCONNECTED reaches the server.
    Before = length(notices(S, 'DISCONNECTED')),
    ok = application:stop(yuzu_gw),
    ?assert(length(notices(S, 'DISCONNECTED')) > Before).

%% The supervisor is held back with start requests queued, then a suspend
%% request (so that it stops right after the starts, with its reductions as the
%% starts left them), then Filler messages it must not read past. gen_statem:
%% start_link/3 as the start function reads past every one of them once per
%% start: about Filler reductions a start.
start_cost_does_not_grow_with_the_backlog() ->
    PerStart0 = reductions_per_start(<<"oa-cost-a">>, 20, 0),
    PerStart1 = reductions_per_start(<<"oa-cost-b">>, 20, 20000),
    %% With start_owner/1 a start costs a few dozen reductions at any backlog;
    %% a start that waits for its child costs about Filler.
    ?assert(PerStart0 < 2000),
    ?assert(PerStart1 < 2000).

reductions_per_start(Prefix, K, Filler) ->
    Sup = whereis(yuzu_gw_agent_sup),
    Parent = self(),
    true = erlang:suspend_process(Sup),
    ets:insert(?TAB, {suspended, Sup}),
    Streams = [start_async(<<Prefix/binary, "-", (integer_to_binary(I))/binary>>, Parent)
               || I <- lists:seq(1, K)],
    %% Counted by kind: another process of the application may have a call of
    %% its own queued here (the gauge counts this supervisor's children).
    ok = await_queued(Sup, start_child, K),
    Suspender = spawn(fun() -> ok = sys:suspend(Sup, 30000), Parent ! {self(), suspended} end),
    ets:insert(?TAB, {proc, Suspender}),
    %% The suspend request itself, not any system message: the gauge sends
    %% this supervisor a `{statistics, get}' probe of its own every sample
    %% (seen queued here beside the suspend request).
    ok = await_queued(Sup, suspend, 1),
    Dead = spawn(fun() -> ok end),
    Mon = monitor(process, Dead),
    receive {'DOWN', Mon, process, Dead, _} -> ok end,
    [Sup ! {'EXIT', Dead, normal} || _ <- lists:seq(1, Filler)],
    {reductions, R0} = process_info(Sup, reductions),
    true = erlang:resume_process(Sup),
    ets:match_delete(?TAB, {suspended, Sup}),
    receive {Suspender, suspended} -> ok after 30000 -> error(supervisor_not_suspended) end,
    {reductions, R1} = process_info(Sup, reductions),
    ok = sys:resume(Sup),
    [receive {started, Stream, {ok, _}} -> ok after 10000 -> error(start_timeout) end
     || Stream <- Streams],
    ok = wait_until(fun() -> queue_len(Sup) =:= 0 end, ?PROMPT_MS),
    (R1 - R0) div K.

%% The messages of one kind in Pid's mailbox.
queued(Pid, Kind) ->
    maps:get(Kind, census(Pid), 0).

census(Pid) ->
    {messages, Msgs} = process_info(Pid, messages),
    lists:foldl(fun(M, Acc) -> maps:update_with(kind(M), fun(N) -> N + 1 end, 1, Acc) end,
                #{}, Msgs).

%% Wait for exactly N messages of Kind in Pid's mailbox; a timeout says what
%% the mailbox held and what Pid was doing.
await_queued(Pid, Kind, N) ->
    case wait_until(fun() -> queued(Pid, Kind) =:= N end, ?PROMPT_MS) of
        ok -> ok;
        timeout -> error({not_queued, Kind, N, census(Pid),
                          process_info(Pid, [status, current_function])})
    end.

kind({'$gen_call', _, {start_child, _}}) -> start_child;
kind({system, _, suspend})               -> suspend;
kind({system, _, _})                     -> system;
kind(_)                                  -> other.

stale_start_registers_nothing() ->
    Id = <<"oa-stale">>,
    S = <<Id/binary, "-session">>,
    Sup = whereis(yuzu_gw_agent_sup),
    true = erlang:suspend_process(Sup),
    ets:insert(?TAB, {suspended, Sup}),
    Stream = start_async(Id, self()),
    ok = await_queued(Sup, start_child, 1),
    ?assertEqual(1, yuzu_gw_owner_admission:backlog()),
    %% The agent gave up: its connection closed and took the handler with it.
    exit(Stream, kill),
    ok = wait_until(fun() -> not is_process_alive(Stream) end, ?PROMPT_MS),
    true = erlang:resume_process(Sup),
    ets:match_delete(?TAB, {suspended, Sup}),
    ?assertEqual(ok, wait_until(fun() -> events([yuzu, gw, agent, stale_start]) =/= [] end,
                                ?PROMPT_MS)),
    ?assertEqual(ok, wait_until(fun() -> children() =:= [] end, ?PROMPT_MS)),
    %% Nothing registered, nothing announced, no row and no start left behind.
    ?assertEqual(error, yuzu_gw_registry:lookup(Id)),
    ?assertEqual(error, yuzu_gw_registry:lookup_session(S)),
    ?assertEqual([], all_notices(S)),
    ?assertEqual(0, yuzu_gw_owner_admission:backlog()),
    ?assertEqual(error, yuzu_gw_agent_sup:held_session(S)),
    ?assertEqual([], owner_rows()),
    %% The supervisor did not count it as a crash: it is the same process.
    ?assertEqual(Sup, whereis(yuzu_gw_agent_sup)).

heartbeat_admitted_while_starting() ->
    Id = <<"oa-hb">>,
    S = <<Id/binary, "-session">>,
    %% The registry is held back: the owner starts and waits in its registry call.
    ok = sys:suspend(yuzu_gw_registry),
    Conn = spawn(fun conn_loop/0),
    ets:insert(?TAB, {proc, Conn}),
    Stream = start_async(Id, self(), #{conn => Conn}),
    ok = wait_until(fun() -> length(children()) =:= 1 end, ?PROMPT_MS),
    ?assertEqual(1, yuzu_gw_owner_admission:backlog()),
    %% No table of the registry holds the session ...
    ?assertEqual(error, yuzu_gw_registry:lookup_session(S)),
    ?assertEqual(error, yuzu_gw_registry:lookup_pending_session(S)),
    %% ... and its heartbeat is admitted, on the connection of its Subscribe
    %% stream and on no other.
    Ctx = ctx_with(Conn),
    ?assertEqual(ok, yuzu_gw_heartbeat_admission:check(Ctx, S)),
    Other = spawn(fun() -> receive _ -> ok end end),
    ets:insert(?TAB, {proc, Other}),
    ?assertMatch({reject, _}, yuzu_gw_heartbeat_admission:check(ctx_with(Other), S)),
    ?assertMatch({reject, _}, yuzu_gw_heartbeat_admission:check(Ctx, <<"another-session">>)),
    ok = sys:resume(yuzu_gw_registry),
    receive {started, Stream, {ok, _}} -> ok after 10000 -> error(start_timeout) end,
    %% Registered: admitted by the registry's own row, and nothing in flight.
    ?assertMatch({ok, _}, yuzu_gw_registry:lookup_session(S)),
    ?assertEqual(ok, yuzu_gw_heartbeat_admission:check(Ctx, S)),
    ?assertEqual(ok, wait_until(fun() -> yuzu_gw_owner_admission:backlog() =:= 0 end,
                                ?PROMPT_MS)).

register_shed_at_the_backlog_bound() ->
    application:set_env(yuzu_gw, owner_start_backlog_max, 2),
    Keys = [begin
                K = make_ref(),
                ok = yuzu_gw_owner_admission:start_begin(K, <<"sx">>, conn_x, <<"oa-agent">>),
                K
            end || _ <- [1, 2]],
    application:set_env(yuzu_gw, register_retry_hint_ms, 3000),
    Req = register_req(<<"oa-shed">>),
    Hint = yuzu_gw_retry_hint:trailer_name(),
    {grpc_error, {Status, _Msg}, Trailers} = yuzu_gw_agent_service:register(ctx_with(conn_a), Req),
    ?assertEqual(?GRPC_STATUS_UNAVAILABLE, Status),
    %% The refusal says how long to stay away: one trailer field, decimal
    %% milliseconds, which the gRPC layer sends as it is. At the bound it is
    %% the configured delay.
    ?assertEqual(#{Hint => <<"3000">>}, Trailers),
    ?assertEqual(Trailers, yuzu_grpc_frame:normalize_extra_trailers(Trailers)),
    ?assertEqual([owner_start_backlog], [R || {_, R} <- events([yuzu, gw, register, refused])]),
    %% Nothing went to the server and nothing was reserved or stored.
    ?assertEqual(0, proxy_registers()),
    ?assertEqual(0, ets:info(yuzu_gw_pending, size)),
    %% Digits only and at most 300000, with the largest setting too: a gRPC
    %% C++ client fails the whole call (INTERNAL instead of this refusal) on a
    %% value of the standard field that is not an integer.
    application:set_env(yuzu_gw, register_retry_hint_ms, 300000),
    {grpc_error, {?GRPC_STATUS_UNAVAILABLE, _}, Longest} =
        yuzu_gw_agent_service:register(ctx_with(conn_a), Req),
    ?assertEqual([Hint], maps:keys(Longest)),
    ?assertEqual(match, re:run(maps:get(Hint, Longest), <<"^[0-9]+$">>,
                               [{capture, none}, dollar_endonly])),
    ?assert(binary_to_integer(maps:get(Hint, Longest)) =< 300000),
    application:set_env(yuzu_gw, register_retry_hint_ms, 3000),
    %% Twice the bound in flight: twice the delay.
    More = [begin
                K = make_ref(),
                ok = yuzu_gw_owner_admission:start_begin(K, <<"sx">>, conn_x, <<"oa-agent">>),
                K
            end || _ <- [1, 2]],
    ?assertMatch({grpc_error, {?GRPC_STATUS_UNAVAILABLE, _}, #{Hint := <<"6000">>}},
                 yuzu_gw_agent_service:register(ctx_with(conn_a), Req)),
    [yuzu_gw_owner_admission:start_done(K) || K <- More],
    %% A refusal that waiting does not cure carries no delay, even while the
    %% gateway sheds: an agent id the server would refuse.
    ?assertMatch({grpc_error, {?GRPC_STATUS_INVALID_ARGUMENT, _}},
                 yuzu_gw_agent_service:register(ctx_with(conn_a), register_req(<<>>))),
    %% Switched off: the same refusal without the field.
    application:set_env(yuzu_gw, register_retry_hint_ms, 0),
    ?assertMatch({grpc_error, {?GRPC_STATUS_UNAVAILABLE, _}},
                 yuzu_gw_agent_service:register(ctx_with(conn_a), Req)),
    ?assertEqual(0, proxy_registers()),
    %% Below the bound again: the same Register goes through.
    [yuzu_gw_owner_admission:start_done(K) || K <- Keys],
    ?assertMatch({ok, #{session_id := _}, _},
                 yuzu_gw_agent_service:register(ctx_with(conn_a), Req)),
    ?assertEqual(1, proxy_registers()).

%% A supervisor held back for longer than the stale age, with a Subscribe
%% handler still waiting in its queue. That start is work still to be done:
%% it stays counted, Register stays refused, and when the supervisor resumes
%% the handler that waited gets its owner.
live_start_holds_the_bound_through_a_stall() ->
    application:set_env(yuzu_gw, owner_start_backlog_max, 1),
    Id = <<"oa-held">>,
    Sup = whereis(yuzu_gw_agent_sup),
    true = erlang:suspend_process(Sup),
    ets:insert(?TAB, {suspended, Sup}),
    Stream = start_async(Id, self()),
    ok = await_queued(Sup, start_child, 1),
    ?assertEqual({busy, owner_start_backlog}, yuzu_gw_owner_admission:register_admission()),
    [Record] = ets:tab2list(yuzu_gw_owner_starts),
    ok = yuzu_gw_owner_admission:age_start(element(1, Record), 121000),
    ok = yuzu_gw_owner_admission:forget_sweeps(),
    ?assertEqual({busy, owner_start_backlog}, yuzu_gw_owner_admission:register_admission()),
    ok = yuzu_gw_owner_admission:sweep_now(),
    ?assertEqual(1, yuzu_gw_owner_admission:backlog()),
    ?assertEqual(1, queued(Sup, start_child)),
    ?assert(is_process_alive(Stream)),
    true = erlang:resume_process(Sup),
    ets:match_delete(?TAB, {suspended, Sup}),
    receive {started, Stream, Result} -> ?assertMatch({ok, _}, Result)
    after 10000 -> error(start_timeout)
    end,
    ?assertMatch({ok, _}, yuzu_gw_registry:lookup(Id)),
    ?assertEqual(ok, wait_until(fun() -> yuzu_gw_owner_admission:backlog() =:= 0 end,
                                ?PROMPT_MS)),
    ?assertEqual(ok, yuzu_gw_owner_admission:register_admission()).

%% A handler stopped by its stream's end after it recorded the start and
%% before its request reached the supervisor: an exit signal, so no `after'
%% runs. While it lived its session was being started and a heartbeat was
%% admitted; once it is gone nothing holds the session, so none is. What it
%% wrote (the record, the row, the session entry) is removed by the sweep.
handler_stopped_before_its_request() ->
    Id = <<"oa-cut">>,
    S = <<Id/binary, "-session">>,
    Conn = spawn(fun conn_loop/0),
    ets:insert(?TAB, {proc, Conn}),
    Test = self(),
    ok = meck:new(yuzu_gw_safe_call, [passthrough, no_link]),
    try
        ok = meck:expect(yuzu_gw_safe_call, guard,
                         fun(yuzu_gw_agent_sup, _Fun, _Why) ->
                                 Test ! {at_request, self()},
                                 receive never -> ok end;
                            (Name, Fun, Why) ->
                                 meck:passthrough([Name, Fun, Why])
                         end),
        Stream = start_async(Id, self(), #{conn => Conn}),
        receive {at_request, Stream} -> ok after 5000 -> error(no_request) end,
        ?assertEqual(1, yuzu_gw_owner_admission:backlog()),
        ?assertEqual(1, length(owner_rows())),
        ?assertEqual(ok, yuzu_gw_heartbeat_admission:check(ctx_with(Conn), S)),
        exit(Stream, kill),
        ok = wait_until(fun() -> not is_process_alive(Stream) end, ?PROMPT_MS),
        %% Heartbeat and ReportInventory ask the same question.
        ?assertMatch({reject, _}, yuzu_gw_heartbeat_admission:check(ctx_with(Conn), S)),
        ?assertEqual(error, yuzu_gw_agent_sup:held_session(S)),
        %% Nothing asked the supervisor, so no owner will tidy up ...
        ?assertEqual([], children()),
        ?assertEqual(1, yuzu_gw_owner_admission:backlog()),
        [Record] = ets:tab2list(yuzu_gw_owner_starts),
        %% ... and the sweep does, once the record is old.
        ok = yuzu_gw_owner_admission:sweep_now(),
        ?assertEqual(1, yuzu_gw_owner_admission:backlog()),
        ok = yuzu_gw_owner_admission:age_start(element(1, Record), 121000),
        ok = yuzu_gw_owner_admission:sweep_now(),
        ?assertEqual(0, yuzu_gw_owner_admission:backlog()),
        ?assertEqual([], ets:tab2list(yuzu_gw_owner_sessions)),
        ?assertEqual(0, ets:info(yuzu_gw_owner_start_conns, size))
    after
        meck:unload(yuzu_gw_safe_call)
    end.

%% Subscribe takes the session's pending row (which held a slot of the
%% connection's session cap) before the owner is started, and the live row
%% that holds the slot afterwards is written only when the registry handles the
%% owner's registration. In between the start in flight holds the slot:
%% without it a connection could bring more sessions than its cap to the
%% point where their heartbeats are admitted, for as long as the starts wait.
start_in_flight_holds_a_connection_slot() ->
    CapKey = {yuzu_gw_registry, max_sessions_per_connection},
    Cap = persistent_term:get(CapKey),
    persistent_term:put(CapKey, 1),
    try
        Conn = spawn(fun conn_loop/0),
        Other = spawn(fun conn_loop/0),
        ets:insert(?TAB, [{proc, Conn}, {proc, Other}]),
        Sup = whereis(yuzu_gw_agent_sup),
        true = erlang:suspend_process(Sup),
        ets:insert(?TAB, {suspended, Sup}),
        A = <<"oa-slot-a">>, B = <<"oa-slot-b">>,
        Stream = start_async(A, self(), #{conn => Conn}),
        ok = await_queued(Sup, start_child, 1),
        %% A's session is in no table of the registry ...
        ?assertEqual(error, yuzu_gw_registry:lookup_session(<<A/binary, "-session">>)),
        ?assertEqual(error, yuzu_gw_registry:lookup_pending_session(<<A/binary, "-session">>)),
        %% ... and holds the connection's one slot against another agent,
        ?assertEqual({error, session_limit}, yuzu_gw_registry:reserve_session(Conn, B)),
        %% not against A itself (a new registration of A replaces its session)
        Free = fun(Result) ->
                       ?assertMatch({ok, _}, Result),
                       {ok, Reservation} = Result,
                       yuzu_gw_registry:release_session(Reservation)
               end,
        Free(yuzu_gw_registry:reserve_session(Conn, A)),
        %% and not on another connection.
        Free(yuzu_gw_registry:reserve_session(Other, B)),
        %% Its handler gone, the start holds nothing.
        exit(Stream, kill),
        ok = wait_until(fun() -> not is_process_alive(Stream) end, ?PROMPT_MS),
        Free(yuzu_gw_registry:reserve_session(Conn, B)),
        true = erlang:resume_process(Sup),
        ets:match_delete(?TAB, {suspended, Sup}),
        ?assertEqual(ok, wait_until(fun() -> yuzu_gw_owner_admission:backlog() =:= 0 end,
                                    ?PROMPT_MS))
    after
        persistent_term:put(CapKey, Cap)
    end.

%% The registry counts a connection's sessions from tables that a Subscribe
%% handler changes while it counts: the handler takes the pending row and then
%% records the start. The registry therefore reads the pending rows first and
%% the starts after them. Here the session moves on just after the registry
%% read the starts: read in the other order, it would be in neither of the two
%% reads.
count_follows_a_session_on_the_move() ->
    CapKey = {yuzu_gw_registry, max_sessions_per_connection},
    Cap = persistent_term:get(CapKey),
    persistent_term:put(CapKey, 1),
    A = <<"oa-move-a">>, B = <<"oa-move-b">>, S = <<"oa-move-session">>,
    Conn = spawn(fun conn_loop/0),
    ets:insert(?TAB, {proc, Conn}),
    Key = make_ref(),
    ok = yuzu_gw_registry:store_pending(S, pending_info(A, Conn)),
    ok = meck:new(yuzu_gw_owner_admission, [passthrough, no_link]),
    try
        ok = meck:expect(yuzu_gw_owner_admission, starts_on_connection,
                         fun(C, Agent) ->
                                 Starts = meck:passthrough([C, Agent]),
                                 case yuzu_gw_registry:lookup_pending_session(S) of
                                     {ok, _} ->
                                         #{agent_id := A} = yuzu_gw_registry:take_pending(S),
                                         ok = yuzu_gw_owner_admission:start_begin(Key, S, Conn, A);
                                     error ->
                                         ok
                                 end,
                                 Starts
                         end),
        ?assertEqual({error, session_limit}, yuzu_gw_registry:reserve_session(Conn, B)),
        %% The session did move during that call, and the start holds the slot
        %% from then on.
        ?assertEqual(error, yuzu_gw_registry:lookup_pending_session(S)),
        ?assertEqual(1, yuzu_gw_owner_admission:backlog()),
        ?assertEqual({error, session_limit}, yuzu_gw_registry:reserve_session(Conn, B))
    after
        meck:unload(yuzu_gw_owner_admission),
        yuzu_gw_owner_admission:start_done(Key),
        persistent_term:put(CapKey, Cap)
    end.

%% The start record is written when the pending row has been taken, and only
%% then: a Subscribe that names no registration records nothing.
subscribe_without_a_registration_records_nothing() ->
    Conn = spawn(fun conn_loop/0),
    ets:insert(?TAB, {proc, Conn}),
    ok = meck:expect(yuzu_gw_conn, key_from_stream, fun(_Stream) -> Conn end),
    ok = meck:new(yuzu_gw_owner_admission, [passthrough, no_link]),
    try
        Handler = subscribe_async(<<"oa-never-registered">>, Conn),
        receive
            {subscribe_ended, Handler, Result} ->
                ?assertMatch({thrown, {grpc_error, {?GRPC_STATUS_NOT_FOUND, _}}}, Result)
        after 10000 ->
            error(subscribe_did_not_end)
        end,
        ?assertEqual(0, meck:num_calls(yuzu_gw_owner_admission, start_begin, '_')),
        ?assertEqual(0, yuzu_gw_owner_admission:backlog()),
        ?assertEqual(0, ets:info(yuzu_gw_owner_start_conns, size))
    after
        meck:unload(yuzu_gw_owner_admission),
        meck:delete(yuzu_gw_conn, key_from_stream, 1)
    end.

%% The Subscribe handler writes the start record itself, right after it took
%% the pending row: under the agent of that row, on the connection of its
%% stream, and with itself as the handler that waits (the session cap counts
%% the entry by agent id, and only while that handler is alive). The supervisor
%% is held, so the start stays in flight; when it resumes the session registers
%% and the record goes.
subscribe_records_the_start_it_asks_for() ->
    A = <<"oa-row-a">>, S = <<"oa-row-s">>,
    Sup = whereis(yuzu_gw_agent_sup),
    true = erlang:suspend_process(Sup),
    ets:insert(?TAB, {suspended, Sup}),
    Conn = spawn(fun conn_loop/0),
    ets:insert(?TAB, {proc, Conn}),
    ok = meck:expect(yuzu_gw_conn, key_from_stream, fun(_Stream) -> Conn end),
    try
        ok = yuzu_gw_registry:store_pending(S, pending_info(A, Conn)),
        Queued = queued(Sup, start_child),
        Handler = subscribe_async(S, Conn),
        ok = await_queued(Sup, start_child, Queued + 1),
        ?assertEqual(error, yuzu_gw_registry:lookup_pending_session(S)),
        ?assertMatch([{Conn, _Key, A, Handler}], ets:lookup(yuzu_gw_owner_start_conns, Conn)),
        ?assertEqual(1, yuzu_gw_owner_admission:backlog())
    after
        meck:delete(yuzu_gw_conn, key_from_stream, 1)
    end,
    true = erlang:resume_process(Sup),
    ets:match_delete(?TAB, {suspended, Sup}),
    ?assertEqual(ok, wait_until(fun() -> yuzu_gw_owner_admission:backlog() =:= 0 end,
                                ?PROMPT_MS)),
    ?assertMatch({ok, {_, S}}, yuzu_gw_registry:lookup_local_session(A)).

%% The handler writes its start record before it asks the connection's quota,
%% so the session holds its slot while the quota is read. The quota check here
%% looks at the two tables at the moment it is asked, and then refuses: the
%% entry and the record must be there then, and gone once the Subscribe has
%% been refused.
start_is_recorded_before_the_quota_is_asked() ->
    Test = self(),
    A = <<"oa-quota-a">>, S = <<"oa-quota-s">>,
    Conn = spawn(fun conn_loop/0),
    ets:insert(?TAB, {proc, Conn}),
    ok = meck:expect(yuzu_gw_conn, key_from_stream, fun(_Stream) -> Conn end),
    ok = meck:new(yuzu_gw_registry, [passthrough, no_link]),
    try
        ok = meck:expect(yuzu_gw_registry, session_admission,
                         fun(C, Agent) ->
                                 Test ! {asked, self(), C, Agent,
                                         ets:lookup(yuzu_gw_owner_start_conns, C),
                                         yuzu_gw_owner_admission:backlog()},
                                 {error, session_limit}
                         end),
        ok = yuzu_gw_registry:store_pending(S, pending_info(A, Conn)),
        Handler = subscribe_async(S, Conn),
        receive
            {asked, Handler, Conn, A, Entries, Backlog} ->
                ?assertMatch([{Conn, _Key, A, Handler}], Entries),
                ?assertEqual(1, Backlog)
        after 10000 ->
            error(quota_not_asked)
        end,
        receive
            {subscribe_ended, Handler, Result} ->
                ?assertMatch({thrown, {grpc_error, {?GRPC_STATUS_UNAVAILABLE, _}}}, Result)
        after 10000 ->
            error(subscribe_did_not_end)
        end,
        ?assertEqual(0, yuzu_gw_owner_admission:backlog()),
        ?assertEqual(0, ets:info(yuzu_gw_owner_start_conns, size)),
        ?assertEqual(error, yuzu_gw_registry:lookup_session(S))
    after
        meck:unload(yuzu_gw_registry),
        meck:delete(yuzu_gw_conn, key_from_stream, 1)
    end.

%% The acknowledgement of a registration names the process that registered.
%% The supervisor restarts an owner that ended before it had claimed its row
%% under the same start arguments, acknowledgement alias included; when that
%% successor registers, the caller that was given the first pid must be handed
%% the successor, not a process that is gone.
caller_gets_the_process_that_registered() ->
    Id = <<"oa-ack">>,
    S = <<Id/binary, "-session">>,
    Conn = spawn(fun conn_loop/0),
    ets:insert(?TAB, {proc, Conn}),
    {Gone, MRef} = spawn_monitor(fun() -> ok end),
    receive {'DOWN', MRef, process, Gone, _} -> ok after 5000 -> error(still_alive) end,
    Alias = alias([reply]),
    {ok, Owner} = yuzu_gw_agent:start_owner((args(Id, S, Conn))#{registered_ack => Alias}),
    try
        %% The acknowledgement is in the mailbox before the wait begins, as it
        %% is when the successor registered while the caller was still busy.
        receive {Alias, _} = Ack -> self() ! Ack after 10000 -> error(no_acknowledgement) end,
        ?assertEqual({ok, Owner}, yuzu_gw_agent:await_registration(Gone, Alias)),
        ?assertMatch({ok, {Owner, S}}, yuzu_gw_registry:lookup_local_session(Id))
    after
        unalias(Alias),
        yuzu_gw_agent:disconnect(Owner)
    end.

%% [register by P2] then ['DOWN' of P1] in the registry's mailbox: the register
%% drops P1's monitor (without `flush'), and the 'DOWN' that was already on its
%% way must change nothing.
registry_ignores_a_dropped_monitors_down() ->
    Id = <<"oa-reg">>,
    P1 = spawn(fun() -> receive stop -> ok end end),
    P2 = spawn(fun() -> receive stop -> ok end end),
    ets:insert(?TAB, [{proc, P1}, {proc, P2}]),
    ok = yuzu_gw_registry:register_agent(Id, P1, <<"s1">>, [], <<"h">>, #{}, conn_a),
    ok = sys:suspend(yuzu_gw_registry),
    Parent = self(),
    Caller = spawn(fun() ->
                           Parent ! {self(), yuzu_gw_registry:register_agent(
                                               Id, P2, <<"s2">>, [], <<"h">>, #{}, conn_a)}
                   end),
    Registry = whereis(yuzu_gw_registry),
    ok = wait_until(fun() -> lists:any(fun({'$gen_call', {From, _}, _}) -> From =:= Caller;
                                          (_) -> false
                                       end, element(2, process_info(Registry, messages)))
                    end, ?PROMPT_MS),
    exit(P1, kill),
    ok = wait_until(fun() -> lists:any(fun({'DOWN', _, process, P, _}) -> P =:= P1;
                                          (_) -> false
                                       end, element(2, process_info(Registry, messages)))
                    end, ?PROMPT_MS),
    ok = sys:resume(yuzu_gw_registry),
    receive {Caller, Result} -> ?assertEqual(ok, Result) after 10000 -> error(register_timeout) end,
    %% A call behind the 'DOWN': the registry has handled both by the time it answers.
    _ = yuzu_gw_registry:agent_count(),
    _ = sys:get_state(yuzu_gw_registry),
    ?assertEqual({ok, P2}, yuzu_gw_registry:lookup(Id)),
    ?assertMatch({ok, #{conn_key := conn_a}}, yuzu_gw_registry:lookup_session(<<"s2">>)),
    ?assertEqual(error, yuzu_gw_registry:lookup_session(<<"s1">>)),
    %% P2's own exit is still seen: its monitor is the live one.
    exit(P2, kill),
    ?assertEqual(ok, wait_until(fun() -> yuzu_gw_registry:lookup(Id) =:= error end, ?PROMPT_MS)).

%%--------------------------------------------------------------------
%% Helpers
%%--------------------------------------------------------------------

mock() ->
    ok = meck:expect(yuzu_grpc_client, unary,
                     fun(Meta, Path, Req, _Def, _Opts) ->
                         case lists:last(binary:split(Path, <<"/">>, [global])) of
                             <<"NotifyStreamStatus">> ->
                                 ets:insert(?TAB, {notice, maps:get(event, Req),
                                                   maps:get(session_id, Req)}),
                                 {ok, #{acknowledged => true}, #{}};
                             <<"ProxyRegister">> ->
                                 ets:insert(?TAB, {proxy_register, 1}),
                                 %% A restarted owner presents its session and
                                 %% gets it back; a Register gets a new one.
                                 Sid = case maps:get(<<"x-yuzu-session-id">>, Meta, undefined) of
                                           undefined ->
                                               iolist_to_binary(
                                                 ["minted-",
                                                  integer_to_binary(
                                                    erlang:unique_integer([positive]))]);
                                           Presented ->
                                               Presented
                                       end,
                                 {ok, #{session_id => Sid, accepted => true}, #{}};
                             _ ->
                                 {ok, #{}, #{}}
                         end
                     end).

proxy_registers() ->
    length(ets:lookup(?TAB, proxy_register)).

notices(Session, Event) ->
    [E || {notice, E, S} <- ets:lookup(?TAB, notice), S =:= Session, E =:= Event].

all_notices(Session) ->
    [E || {notice, E, S} <- ets:lookup(?TAB, notice), S =:= Session].

events(Event) ->
    [{E, R} || {event, E, R} <- ets:lookup(?TAB, event), E =:= Event].

children() ->
    [P || {_, P, _, _} <- supervisor:which_children(yuzu_gw_agent_sup), is_pid(P)].

owner_rows() ->
    lists:sort([K || {K, _, _, _, _, _, _} <- ets:tab2list(yuzu_gw_owner_sessions)]).

queue_len(Pid) ->
    {message_queue_len, N} = process_info(Pid, message_queue_len),
    N.

ctx_with(Key) ->
    ctx:set(ctx:background(), ?CTX_KEY, Key).

register_req(Id) ->
    #{info => #{agent_id => Id, hostname => <<"host">>, plugins => []}}.

start_with_stream(Id, Fun) ->
    start_with_stream(Id, <<Id/binary, "-session">>, Fun).

%% A stream process whose owner is started through the agent supervisor, as
%% the Subscribe handler does; Fun({Conn, Owner}) is its body afterwards.
start_with_stream(Id, Session, Fun) ->
    Parent = self(),
    Conn = spawn(fun conn_loop/0),
    Stream = spawn(fun() ->
                           {ok, Owner} = yuzu_gw_agent_sup:start_agent(args(Id, Session, Conn)),
                           Parent ! {started, self(), Owner},
                           Fun({Conn, Owner})
                   end),
    ets:insert(?TAB, [{proc, Conn}, {proc, Stream}]),
    Owner = receive {started, Stream, O} -> O after 10000 -> error(start_timeout) end,
    ok = wait_until(fun() -> notices(Session, 'CONNECTED') =/= [] end, ?PROMPT_MS),
    #{agent => Id, owner => Owner, session => Session, relay => Stream, conn => Conn}.

start_async(Id, Parent) ->
    start_async(Id, Parent, #{}).

start_async(Id, Parent, Opts) ->
    start_async(Id, <<Id/binary, "-session">>, Parent, Opts).

%% A stream process that asks for its owner and reports the answer, whatever
%% it is and whenever it comes; it then relays (or ends, on a refusal).
start_async(Id, Session, Parent, Opts) ->
    Stream = spawn(fun() ->
                           Conn = case maps:get(conn, Opts, undefined) of
                                      undefined -> spawn_link(fun conn_loop/0);
                                      C -> C
                                  end,
                           case yuzu_gw_agent_sup:start_agent(args(Id, Session, Conn)) of
                               {ok, Owner} = Ok ->
                                   Parent ! {started, self(), Ok},
                                   relay_stream({Conn, Owner});
                               Other ->
                                   Parent ! {started, self(), Other}
                           end
                   end),
    ets:insert(?TAB, {proc, Stream}),
    Stream.

%% The Subscribe handler itself, for the session Session, on a stream of the
%% stand-in connection Conn (yuzu_gw_conn:key_from_stream/1 must answer Conn):
%% it relays for as long as its owner lives, and reports how it ended.
subscribe_async(Session, Conn) ->
    Parent = self(),
    Handler = spawn(
                fun() ->
                        Stream = #yuzu_grpc_stream{
                                    conn = Conn, stream_id = 1,
                                    ctx = yuzu_grpc:new_ctx(#{<<"x-yuzu-session-id">> => Session},
                                                            self(), undefined, undefined,
                                                            undefined),
                                    method = <<"/yuzu.agent.v1.AgentService/Subscribe">>,
                                    pb = agent_pb, output = 'yuzu.agent.v1.CommandRequest'},
                        Result = try yuzu_gw_agent_service:subscribe(make_ref(), Stream)
                                 catch throw:T -> {thrown, T}
                                 end,
                        Parent ! {subscribe_ended, self(), Result}
                end),
    ets:insert(?TAB, {proc, Handler}),
    Handler.

%% A pending row as Register stores it.
pending_info(Id, Conn) ->
    AgentInfo = #{agent_id => Id, plugins => []},
    #{agent_id => Id, agent_info => AgentInfo, register_req => #{info => AgentInfo},
      peer_addr => <<"127.0.0.1">>, conn_key => Conn}.

args(Id, Session, Conn) ->
    AgentInfo = #{agent_id => Id, plugins => []},
    #{agent_id => Id, agent_info => AgentInfo, stream_pid => self(),
      peer_addr => <<"127.0.0.1">>, session_id => Session,
      register_req => #{info => AgentInfo}, conn_key => Conn}.

%% The real Subscribe relay loop, writing to the stand-in connection.
relay_stream({Conn, Owner}) ->
    Stream = #yuzu_grpc_stream{conn = Conn, stream_id = 1, ctx = undefined,
                               method = <<"/yuzu.agent.v1.AgentService/Subscribe">>,
                               pb = agent_pb, output = 'yuzu.agent.v1.CommandRequest'},
    yuzu_gw_agent_service:stream_loop(make_ref(), Stream, Owner).

%% A stand-in HTTP/2 connection: acknowledges every frame.
conn_loop() ->
    receive
        {{_Conn, _Sid}, {grpc_frame, From, Ack, _Frame}} ->
            From ! {grpc_ack, Ack},
            conn_loop();
        stop ->
            ok
    after 120000 ->
        ok
    end.

httpd_services() ->
    case catch inets:services() of
        L when is_list(L) -> [P || {httpd, P} <- L, is_pid(P)];
        _ -> []
    end.

flush() ->
    receive _ -> flush() after 0 -> ok end.

stop_named(Name) ->
    case whereis(Name) of
        undefined -> ok;
        Pid ->
            catch unlink(Pid),
            Mon = monitor(process, Pid),
            exit(Pid, shutdown),
            receive {'DOWN', Mon, process, Pid, _} -> ok after 5000 -> ok end
    end.

wait_until(Pred, Timeout) ->
    Deadline = erlang:monotonic_time(millisecond) + Timeout,
    wait_until_(Pred, Deadline).

wait_until_(Pred, Deadline) ->
    case catch Pred() of
        true -> ok;
        _ ->
            case erlang:monotonic_time(millisecond) >= Deadline of
                true  -> timeout;
                false -> timer:sleep(10), wait_until_(Pred, Deadline)
            end
    end.
