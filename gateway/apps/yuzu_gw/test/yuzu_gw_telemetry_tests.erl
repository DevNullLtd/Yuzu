%%%-------------------------------------------------------------------
%%% @doc EUnit tests for yuzu_gw_telemetry's event -> Prometheus wiring.
%%%
%%% HA WS-4 4.4 round-2 review (Gate 3 finding NEW-1, Gate 6 findings
%%% COMP-1/COMP-2/NEW-2): the original F2 fix (yuzu_gw_upstream emitting
%%% `[yuzu, gw, upstream, notify_dropped]`) was asserted "Fixed" but the
%%% event was never added to yuzu_gw_telemetry's ?EVENTS list, handle_event/4
%%% clauses, or declare_metrics/0 -- so telemetry:execute/3 on that event
%%% name was a pure no-op (an unattached event name), and the drop stayed
%%% exactly as invisible as before the "fix". Every OTHER producer module's
%%% own tests mock the `telemetry` module entirely (meck `execute` ->
%%% `ok`), which verifies the EMISSION call happened but can NEVER catch a
%%% CONSUMPTION-side wiring gap like this one -- this file exists
%%% specifically to close that blind spot, mirroring
%%% yuzu_gw_authz_tests.erl's own `telemetry_counter_test_` precedent: fire
%%% the REAL event through the REAL attached handler (no meck on
%%% `telemetry` at all) and assert the Prometheus counter actually moves.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_telemetry_tests).
-include_lib("eunit/include/eunit.hrl").

%% The gRPC layer's events reach the counters (same blind spot as above: the
%% producer's own tests only see that the event was emitted).
grpc_layer_metrics_test_() ->
    {setup,
     fun() ->
        {ok, Started} = application:ensure_all_started(prometheus),
        {ok, Started2} = application:ensure_all_started(telemetry),
        catch telemetry:detach(yuzu_gw_prometheus),
        ok = yuzu_gw_telemetry:setup(),
        Started ++ Started2
     end,
     fun(_) -> catch telemetry:detach(yuzu_gw_prometheus) end,
     [
      {"an ignored origin claim reaches the counter, labelled by mode and reason",
       fun() ->
           Labels = [<<"proxy_protocol">>, <<"untrusted_source">>],
           Before = counter_val(yuzu_gw_grpc_origin_ignored_total, Labels),
           telemetry:execute([yuzu, gw, grpc, origin_ignored], #{count => 1},
                             #{mode => proxy_protocol, reason => untrusted_source}),
           ?assertEqual(Before + 1, counter_val(yuzu_gw_grpc_origin_ignored_total, Labels))
       end},
      {"every {mode, reason} the origin module can report has a series at 0 from boot",
       fun() ->
           [?assert(is_integer(counter_val(yuzu_gw_grpc_origin_ignored_total,
                                           [atom_to_binary(M, utf8), atom_to_binary(R, utf8)])))
            || {M, R} <- yuzu_gw_telemetry:origin_ignored_labels()]
       end},
      {"dropped request bytes reach the counter by reason",
       fun() ->
           Labels = [<<"extra_request_data">>],
           Before = counter_val(yuzu_gw_grpc_dropped_data_bytes_total, Labels),
           telemetry:execute([yuzu, gw, grpc, dropped_data], #{bytes => 123},
                             #{reason => extra_request_data, method => <<"/x/Y">>}),
           ?assertEqual(Before + 123, counter_val(yuzu_gw_grpc_dropped_data_bytes_total, Labels))
       end},
      {"the labels on both counters are exactly the atoms the layer emits",
       fun() ->
           %% yuzu_grpc_origin reports no other note for a proxy mode; a new one
           %% needs a series here, or its first occurrence is invisible to increase().
           ?assertEqual(lists:sort([untrusted_source, no_claim, bad_claim]),
                        lists:usort([R || {_, R} <- yuzu_gw_telemetry:origin_ignored_labels()])),
           ?assertEqual([extra_request_data, stream_ended],
                        lists:sort(yuzu_gw_telemetry:dropped_data_reasons()))
       end}
     ]}.

%% yuzu_gw_upstream_calls_dropped_total{rpc_name}: queued upstream calls skipped
%% because the requesting call had ended. The series exist from boot (or the
%% first drop is invisible to increase()), each event moves the series of its
%% own name by its own count, and the label is called rpc_name on the wire.
call_dropped_metric_test_() ->
    Name = yuzu_gw_upstream_calls_dropped_total,
    Value = fun(Rpc) -> prometheus_counter:value(Name, [Rpc]) end,
    Drop = fun(N, Meta) -> telemetry:execute([yuzu, gw, upstream, call_dropped], #{count => N}, Meta) end,
    {setup,
     fun() ->
        {ok, Started} = application:ensure_all_started(prometheus),
        {ok, Started2} = application:ensure_all_started(telemetry),
        catch telemetry:detach(yuzu_gw_prometheus),
        %% Whatever an earlier module left in the series: the first case then
        %% sees what setup() itself creates.
        _ = prometheus_counter:deregister(Name),
        ok = yuzu_gw_telemetry:setup(),
        Started ++ Started2
     end,
     fun(_) -> catch telemetry:detach(yuzu_gw_prometheus) end,
     [
      {"the series of both names exist straight after setup, and no other",
       fun() ->
           ?assertEqual([inventory, register], lists:sort(yuzu_gw_telemetry:upstream_dropped_rpcs())),
           ?assertEqual(0, Value(<<"register">>)),
           ?assertEqual(0, Value(<<"inventory">>)),
           ?assertEqual(undefined, Value(<<"unknown">>))
       end},
      {"the scrape carries the metric, its HELP and the label name rpc_name",
       fun() ->
           Out = prometheus_text_format:format(),
           ?assertNotEqual(nomatch, binary:match(Out, <<"# HELP yuzu_gw_upstream_calls_dropped_total ">>)),
           ?assertNotEqual(nomatch, binary:match(Out, <<"# TYPE yuzu_gw_upstream_calls_dropped_total counter">>)),
           ?assertNotEqual(nomatch,
                           binary:match(Out, <<"yuzu_gw_upstream_calls_dropped_total{rpc_name=\"register\"} ">>)),
           ?assertNotEqual(nomatch,
                           binary:match(Out, <<"yuzu_gw_upstream_calls_dropped_total{rpc_name=\"inventory\"} ">>))
       end},
      {"a dropped register call moves the register series only",
       fun() ->
           {R0, I0} = {Value(<<"register">>), Value(<<"inventory">>)},
           Drop(1, #{rpc_name => <<"register">>}),
           ?assertEqual({R0 + 1, I0}, {Value(<<"register">>), Value(<<"inventory">>)})
       end},
      {"a dropped inventory call moves the inventory series only, by the event's count",
       fun() ->
           {R0, I0} = {Value(<<"register">>), Value(<<"inventory">>)},
           Drop(3, #{rpc_name => <<"inventory">>}),
           ?assertEqual({R0, I0 + 3}, {Value(<<"register">>), Value(<<"inventory">>)})
       end},
      {"a name given as an atom is the same series as the binary",
       fun() ->
           {R0, I0} = {Value(<<"register">>), Value(<<"inventory">>)},
           Drop(2, #{rpc_name => inventory}),
           Drop(1, #{rpc_name => register}),
           ?assertEqual({R0 + 1, I0 + 2}, {Value(<<"register">>), Value(<<"inventory">>)})
       end},
      {"any other kind of name is counted as unknown and the handler stays attached",
       fun() ->
           lists:foreach(
             fun(Bad) ->
                 U0 = case Value(<<"unknown">>) of undefined -> 0; V -> V end,
                 Drop(1, #{rpc_name => Bad}),
                 ?assertEqual(U0 + 1, Value(<<"unknown">>), Bad)
             end, [42, "register", {register}, [register], 1.5]),
           %% a missing name is the same
           U1 = Value(<<"unknown">>),
           Drop(1, #{}),
           ?assertEqual(U1 + 1, Value(<<"unknown">>)),
           %% and the handler still serves a real drop afterwards
           R0 = Value(<<"register">>),
           Drop(1, #{rpc_name => <<"register">>}),
           ?assertEqual(R0 + 1, Value(<<"register">>)),
           ?assert(lists:any(fun(#{id := Id}) -> Id =:= yuzu_gw_prometheus end,
                             telemetry:list_handlers([yuzu, gw, upstream, call_dropped])))
       end}
     ]}.

notify_dropped_test_() ->
    {setup,
     fun() ->
        {ok, Started} = application:ensure_all_started(prometheus),
        {ok, Started2} = application:ensure_all_started(telemetry),
        %% A prior test module's own yuzu_gw_telemetry:setup() call (or a
        %% leaked yuzu_gw_app boot) may have already attached this handler
        %% id -- detach first so re-attaching here is not a silent no-op
        %% under {error, already_exists} (mirrors the authz precedent).
        catch telemetry:detach(yuzu_gw_prometheus),
        ok = yuzu_gw_telemetry:setup(),
        Started ++ Started2
     end,
     fun(_) -> catch telemetry:detach(yuzu_gw_prometheus) end,
     [
      {"a reason outside the closed set, the retired circuit_open, a missing reason and a "
       "non-binary reason all fold into unknown and create no series of their own",
       fun() ->
           assert_folds_into_unknown([yuzu, gw, upstream, notify_dropped],
                                     yuzu_gw_upstream_notify_dropped_total,
                                     [#{reason => <<"other_reason">>},
                                      #{reason => <<"circuit_open">>},
                                      #{},
                                      #{reason => {not_a, label}}])
       end},
      {"the atom at_capacity counts in the at_capacity series, not unknown",
       fun() ->
           BeforeCap = counter_val(yuzu_gw_upstream_notify_dropped_total,
                                    [<<"at_capacity">>]),
           BeforeUnknown = counter_val(yuzu_gw_upstream_notify_dropped_total,
                                        [<<"unknown">>]),
           telemetry:execute([yuzu, gw, upstream, notify_dropped],
                             #{count => 1}, #{reason => at_capacity}),
           ?assertEqual(BeforeCap + 1,
                        counter_val(yuzu_gw_upstream_notify_dropped_total,
                                    [<<"at_capacity">>])),
           ?assertEqual(BeforeUnknown,
                        counter_val(yuzu_gw_upstream_notify_dropped_total,
                                    [<<"unknown">>]))
       end},
      {"at_capacity drop reaches the real Prometheus counter, labeled "
       "distinctly from any other reason",
       fun() ->
           Before = counter_val(yuzu_gw_upstream_notify_dropped_total,
                                 [<<"at_capacity">>]),
           telemetry:execute([yuzu, gw, upstream, notify_dropped],
                             #{count => 1}, #{reason => <<"at_capacity">>}),
           ?assertEqual(Before + 1,
                        counter_val(yuzu_gw_upstream_notify_dropped_total,
                                    [<<"at_capacity">>]))
       end}
     ]}.

%% The Guardian hold series: every one exists straight after setup, each event moves
%% its own series, a reason outside the closed set folds into unknown, and the
%% retired dropped counter is still there at 0.
guardian_hold_series_test_() ->
    {setup,
     fun() ->
        {ok, S1} = application:ensure_all_started(prometheus),
        {ok, S2} = application:ensure_all_started(telemetry),
        catch telemetry:detach(yuzu_gw_prometheus),
        ok = yuzu_gw_telemetry:setup(),
        S1 ++ S2
     end,
     fun(_) -> catch telemetry:detach(yuzu_gw_prometheus) end,
     [
      {"every series exists at 0 (the window at the full limit) after setup, one per closed reason",
       fun() ->
           [?assertNotEqual(undefined, prometheus_counter:value(N, []))
            || N <- [yuzu_gw_guardian_forward_accepted_total,
                     yuzu_gw_guardian_forward_delivered_total,
                     yuzu_gw_guardian_forward_recovered_total]],
           [?assertNotEqual(undefined,
                            prometheus_counter:value(yuzu_gw_guardian_forward_retried_total, [R]))
            || R <- [<<"transport">>, <<"timeout">>, <<"status">>, <<"unacknowledged">>,
                     <<"stream_limit">>, <<"crashed">>]],
           [?assertNotEqual(undefined,
                            prometheus_counter:value(yuzu_gw_guardian_forward_returned_total, [R]))
            || R <- [<<"ttl">>, <<"attempts">>, <<"poison">>, <<"crashed">>, <<"queue_full">>,
                     <<"bytes_full">>, <<"agent_full">>, <<"peer_full">>]],
           [?assertNotEqual(undefined,
                            prometheus_counter:value(yuzu_gw_guardian_forward_lost_total, [R]))
            || R <- [<<"rejected">>, <<"too_large">>, <<"unavailable">>, <<"no_custody">>,
                     <<"no_custody_refused">>]],
           %% a reason is on one counter only: the other has no series for it. `poison' (#10803
           %% row 5: the gateway's inference, returned and owed) has no `lost' series any more
           [?assertEqual(undefined,
                         prometheus_counter:value(yuzu_gw_guardian_forward_lost_total, [R]))
            || R <- [<<"ttl">>, <<"attempts">>, <<"poison">>, <<"crashed">>, <<"queue_full">>,
                     <<"bytes_full">>, <<"agent_full">>, <<"peer_full">>]],
           [?assertEqual(undefined,
                         prometheus_counter:value(yuzu_gw_guardian_forward_returned_total, [R]))
            || R <- [<<"rejected">>, <<"too_large">>, <<"unavailable">>, <<"no_custody">>,
                     <<"no_custody_refused">>]],
           [?assertNotEqual(undefined,
                            prometheus_counter:value(yuzu_gw_guardian_forward_dropped_total, [R]))
            || R <- [<<"circuit_open">>, <<"at_capacity">>]],
           [?assertNotEqual(undefined, prometheus_gauge:value(G, []))
            || G <- [yuzu_gw_guardian_forward_held, yuzu_gw_guardian_forward_held_bytes,
                     yuzu_gw_guardian_forward_oldest_age_seconds,
                     yuzu_gw_guardian_forward_window,
                     yuzu_gw_guardian_owed_agents, yuzu_gw_guardian_owed_oldest_age_seconds]]
       end},
      {"the signal series exist at 0 after setup and each event moves its own, a label outside the closed set folds into unknown",
       fun() ->
           [?assertNotEqual(undefined, prometheus_counter:value(N, [S]))
            || N <- [yuzu_gw_guardian_signal_sent_total, yuzu_gw_guardian_signal_resent_total],
               S <- [<<"hold">>, <<"replay">>]],
           [?assertNotEqual(undefined,
                            prometheus_counter:value(yuzu_gw_guardian_signal_not_sent_total, [R]))
            || R <- [<<"no_session">>, <<"not_streaming">>, <<"stale">>]],
           ?assertNotEqual(undefined,
                           prometheus_counter:value(yuzu_gw_guardian_signal_replies_dropped_total, [])),
           C = fun(N, L) -> prometheus_counter:value(N, L) end,
           S0 = C(yuzu_gw_guardian_signal_sent_total, [<<"hold">>]),
           R0 = C(yuzu_gw_guardian_signal_resent_total, [<<"hold">>]),
           telemetry:execute([yuzu, gw, guardian, signal_sent], #{count => 1},
                             #{signal => hold, resent => false}),
           telemetry:execute([yuzu, gw, guardian, signal_sent], #{count => 1},
                             #{signal => hold, resent => true}),
           ?assertEqual(S0 + 2, C(yuzu_gw_guardian_signal_sent_total, [<<"hold">>])),
           ?assertEqual(R0 + 1, C(yuzu_gw_guardian_signal_resent_total, [<<"hold">>])),
           U0 = case C(yuzu_gw_guardian_signal_sent_total, [<<"unknown">>]) of
                    undefined -> 0;
                    V         -> V
                end,
           telemetry:execute([yuzu, gw, guardian, signal_sent], #{count => 1},
                             #{signal => <<"rm -rf">>, resent => false}),
           ?assertEqual(U0 + 1, C(yuzu_gw_guardian_signal_sent_total, [<<"unknown">>])),
           N0 = C(yuzu_gw_guardian_signal_not_sent_total, [<<"no_session">>]),
           telemetry:execute([yuzu, gw, guardian, signal_not_sent], #{count => 1},
                             #{reason => no_session}),
           ?assertEqual(N0 + 1, C(yuzu_gw_guardian_signal_not_sent_total, [<<"no_session">>])),
           S1 = C(yuzu_gw_guardian_signal_not_sent_total, [<<"stale">>]),
           telemetry:execute([yuzu, gw, guardian, signal_not_sent], #{count => 1},
                             #{reason => stale}),
           ?assertEqual(S1 + 1, C(yuzu_gw_guardian_signal_not_sent_total, [<<"stale">>])),
           D0 = C(yuzu_gw_guardian_signal_replies_dropped_total, []),
           telemetry:execute([yuzu, gw, guardian, signal_reply_dropped], #{count => 1}, #{}),
           ?assertEqual(D0 + 1, C(yuzu_gw_guardian_signal_replies_dropped_total, [])),
           %% #10803: the acknowledged-hold counter exists at 0 and its event moves it
           A0 = C(yuzu_gw_guardian_holds_acked_total, []),
           telemetry:execute([yuzu, gw, guardian, hold_acked], #{count => 1}, #{}),
           ?assertEqual(A0 + 1, C(yuzu_gw_guardian_holds_acked_total, [])),
           %% #10803: the answers to a replay, by a closed label, and the
           %% no-custody count
           [?assertNotEqual(undefined, C(yuzu_gw_guardian_replay_answered_total, [Ans]))
            || Ans <- [<<"done">>, <<"unclean">>, <<"busy">>]],
           [begin
                V0 = C(yuzu_gw_guardian_replay_answered_total, [atom_to_binary(Ans, utf8)]),
                telemetry:execute([yuzu, gw, guardian, replay_answered], #{count => 1},
                                  #{answer => Ans}),
                ?assertEqual(V0 + 1, C(yuzu_gw_guardian_replay_answered_total,
                                       [atom_to_binary(Ans, utf8)]))
            end || Ans <- [done, unclean, busy]],
           %% an answer outside the closed set folds into the unknown series
           telemetry:execute([yuzu, gw, guardian, replay_answered], #{count => 1}, #{answer => <<"x">>}),
           NC0 = C(yuzu_gw_guardian_no_custody_total, []),
           telemetry:execute([yuzu, gw, guardian, no_custody], #{count => 1}, #{}),
           ?assertEqual(NC0 + 1, C(yuzu_gw_guardian_no_custody_total, []))
       end},
      {"the unanswered counter and the reserved gauge exist at 0 after setup and their events move them",
       fun() ->
           ?assertNotEqual(undefined,
                           prometheus_counter:value(yuzu_gw_guardian_signal_unanswered_total, [])),
           ?assertNotEqual(undefined, prometheus_gauge:value(yuzu_gw_guardian_replay_reserved, [])),
           U0 = prometheus_counter:value(yuzu_gw_guardian_signal_unanswered_total, []),
           S0 = prometheus_counter:value(yuzu_gw_guardian_acks_sent_total, []),
           telemetry:execute([yuzu, gw, guardian, acks_sent], #{count => 3}, #{}),
           ?assertEqual(S0 + 3, prometheus_counter:value(yuzu_gw_guardian_acks_sent_total, [])),
           [begin
                %% `unknown' has no series until a value outside the set arrives
                D0 = case prometheus_counter:value(yuzu_gw_guardian_acks_dropped_total, [L]) of
                         undefined -> 0;
                         V -> V
                     end,
                telemetry:execute([yuzu, gw, guardian, acks_dropped], #{count => 2},
                                  #{reason => R}),
                ?assertEqual(D0 + 2,
                             prometheus_counter:value(yuzu_gw_guardian_acks_dropped_total, [L]))
            end || {R, L} <- [{node_cap, <<"node_cap">>}, {no_session, <<"no_session">>},
                              {not_streaming, <<"not_streaming">>}, {bogus, <<"unknown">>}]],
           telemetry:execute([yuzu, gw, guardian, signal_unanswered], #{count => 1}, #{}),
           ?assertEqual(U0 + 1,
                        prometheus_counter:value(yuzu_gw_guardian_signal_unanswered_total, [])),
           telemetry:execute([yuzu, gw, guardian, replay_reserved], #{agents => 7}, #{}),
           ?assertEqual(7, prometheus_gauge:value(yuzu_gw_guardian_replay_reserved, [])),
           telemetry:execute([yuzu, gw, guardian, replay_reserved], #{agents => 0}, #{}),
           ?assertEqual(0, prometheus_gauge:value(yuzu_gw_guardian_replay_reserved, []))
       end},
      %% G8E-4: the reasons are written out here, not read from the closed set, so a reason
      %% dropped from the set (its event then counted as unknown) fails this test.
      {"each owed-dropped reason exists at 0 after setup and its event moves its own series, not unknown",
       fun() ->
           C = fun(R) -> prometheus_counter:value(yuzu_gw_guardian_owed_dropped_total, [R]) end,
           [begin
                ?assertNotEqual(undefined, C(R)),
                U0 = case C(<<"unknown">>) of undefined -> 0; V -> V end,
                V0 = C(R),
                telemetry:execute([yuzu, gw, guardian, owed_dropped], #{count => 1},
                                  #{reason => binary_to_existing_atom(R, utf8)}),
                ?assertEqual(V0 + 1, C(R)),
                ?assertEqual(U0, case C(<<"unknown">>) of undefined -> 0; V2 -> V2 end)
            end || R <- [<<"absent">>, <<"stale_session">>, <<"session_ended">>]]
       end},
      {"the replay gate reason gauge exists at 0 for each of its six reasons, an event sets exactly one to 1, and a reason outside the closed set sets none",
       fun() ->
           Reasons = [<<"open">>, <<"stopping">>, <<"breaker">>, <<"no_recent_success">>,
                      <<"shared_failure">>, <<"no_table">>],
           ?assertEqual(lists:sort(Reasons),
                        lists:sort([atom_to_binary(R, utf8)
                                    || R <- yuzu_gw_guardian_signal:gate_reasons()])),
           Read = fun() -> [prometheus_gauge:value(yuzu_gw_guardian_replay_gate, [R]) || R <- Reasons] end,
           ?assertEqual(lists:duplicate(6, 0), Read()),
           [begin
                telemetry:execute([yuzu, gw, guardian, replay_gate], #{}, #{reason => binary_to_atom(Why, utf8)}),
                ?assertEqual([case R of Why -> 1; _ -> 0 end || R <- Reasons], Read())
            end || Why <- Reasons],
           telemetry:execute([yuzu, gw, guardian, replay_gate], #{}, #{reason => not_a_reason}),
           ?assertEqual(lists:duplicate(6, 0), Read())
       end},
      {"#10803: the sessions-without-a-peer-key gauge exists at 0 for each closed cause and its event sets both",
       fun() ->
           [?assertEqual(0, prometheus_gauge:value(yuzu_gw_guardian_sessions_without_peer_key, [C]))
            || C <- [<<"placeholder">>, <<"unparsed">>]],
           telemetry:execute([yuzu, gw, guardian, peerless], #{placeholder => 7, unparsed => 2}, #{}),
           ?assertEqual({7, 2}, {prometheus_gauge:value(yuzu_gw_guardian_sessions_without_peer_key, [<<"placeholder">>]),
                                 prometheus_gauge:value(yuzu_gw_guardian_sessions_without_peer_key, [<<"unparsed">>])}),
           telemetry:execute([yuzu, gw, guardian, peerless], #{placeholder => 0, unparsed => 0}, #{}),
           ?assertEqual(0, prometheus_gauge:value(yuzu_gw_guardian_sessions_without_peer_key, [<<"placeholder">>]))
       end},
      {"the owed event sets the two owed gauges",
       fun() ->
           telemetry:execute([yuzu, gw, guardian, owed],
                             #{agents => 9, oldest_age_seconds => 42.5}, #{}),
           ?assertEqual(9, prometheus_gauge:value(yuzu_gw_guardian_owed_agents, [])),
           ?assertEqual(42.5,
                        prometheus_gauge:value(yuzu_gw_guardian_owed_oldest_age_seconds, [])),
           telemetry:execute([yuzu, gw, guardian, owed],
                             #{agents => 0, oldest_age_seconds => 0}, #{}),
           ?assertEqual(0, prometheus_gauge:value(yuzu_gw_guardian_owed_agents, []))
       end},
      {"con-5: the window gauge is seeded from guardian_forward_max_inflight, not a literal",
       fun() ->
           try
               application:set_env(yuzu_gw, guardian_forward_max_inflight, 7),
               ok = yuzu_gw_telemetry:setup(),
               ?assertEqual(7, prometheus_gauge:value(yuzu_gw_guardian_forward_window, [])),
               application:unset_env(yuzu_gw, guardian_forward_max_inflight),
               ok = yuzu_gw_telemetry:setup(),
               ?assertEqual(50, prometheus_gauge:value(yuzu_gw_guardian_forward_window, []))
           after
               application:unset_env(yuzu_gw, guardian_forward_max_inflight)
           end
       end},
      {"each event moves its own counter, by reason where it has one",
       fun() ->
           Ev = fun(Name, Meta) ->
                    telemetry:execute([yuzu, gw, guardian, Name], #{count => 1}, Meta) end,
           C = fun(Name, L) -> counter_val(Name, L) end,
           B1 = C(yuzu_gw_guardian_forward_accepted_total, []),
           B2 = C(yuzu_gw_guardian_forward_delivered_total, []),
           B3 = C(yuzu_gw_guardian_forward_retried_total, [<<"timeout">>]),
           B4 = C(yuzu_gw_guardian_forward_returned_total, [<<"ttl">>]),
           B4b = C(yuzu_gw_guardian_forward_lost_total, [<<"rejected">>]),
           B5 = C(yuzu_gw_guardian_forward_recovered_total, []),
           Ev(forward_accepted, #{}),
           Ev(forward_delivered, #{}),
           Ev(forward_retried, #{reason => timeout}),
           Ev(forward_returned, #{reason => ttl}),
           Ev(forward_lost, #{reason => rejected}),
           Ev(forward_recovered, #{}),
           ?assertEqual(B1 + 1, C(yuzu_gw_guardian_forward_accepted_total, [])),
           ?assertEqual(B2 + 1, C(yuzu_gw_guardian_forward_delivered_total, [])),
           ?assertEqual(B3 + 1, C(yuzu_gw_guardian_forward_retried_total, [<<"timeout">>])),
           ?assertEqual(B4 + 1, C(yuzu_gw_guardian_forward_returned_total, [<<"ttl">>])),
           ?assertEqual(B4b + 1, C(yuzu_gw_guardian_forward_lost_total, [<<"rejected">>])),
           ?assertEqual(B5 + 1, C(yuzu_gw_guardian_forward_recovered_total, []))
       end},
      {"a reason outside the closed set folds into unknown and makes no series of its own",
       fun() ->
           assert_folds_into_unknown([yuzu, gw, guardian, forward_lost],
                                     yuzu_gw_guardian_forward_lost_total,
                                     [#{reason => <<"shutdown">>}, #{reason => <<"encode">>},
                                      #{}, #{reason => {not_a, label}},
                                      %% a reason of the other counter is not one of this one
                                      #{reason => ttl}]),
           assert_folds_into_unknown([yuzu, gw, guardian, forward_returned],
                                     yuzu_gw_guardian_forward_returned_total,
                                     [#{reason => <<"shutdown">>}, #{reason => <<"encode">>},
                                      #{}, #{reason => {not_a, label}},
                                      #{reason => rejected}]),
           assert_folds_into_unknown([yuzu, gw, guardian, forward_retried],
                                     yuzu_gw_guardian_forward_retried_total,
                                     [#{reason => <<"other">>}, #{}])
       end},
      {"the held event sets the four gauges",
       fun() ->
           telemetry:execute([yuzu, gw, guardian, forward_held],
                             #{held => 7, bytes => 4096, oldest_age_seconds => 12.5, window => 25},
                             #{}),
           ?assertEqual(7, prometheus_gauge:value(yuzu_gw_guardian_forward_held, [])),
           ?assertEqual(4096, prometheus_gauge:value(yuzu_gw_guardian_forward_held_bytes, [])),
           ?assertEqual(12.5,
                        prometheus_gauge:value(yuzu_gw_guardian_forward_oldest_age_seconds, [])),
           ?assertEqual(25, prometheus_gauge:value(yuzu_gw_guardian_forward_window, [])),
           telemetry:execute([yuzu, gw, guardian, forward_held],
                             #{held => 0, bytes => 0, oldest_age_seconds => 0, window => 50}, #{}),
           ?assertEqual(0, prometheus_gauge:value(yuzu_gw_guardian_forward_held, []))
       end}
     ]}.

counter_val(Name, Labels) ->
    case prometheus_counter:value(Name, Labels) of
        undefined -> 0;
        V -> V
    end.

%% Every event in Metas folds into the `unknown' series of Counter (so the series
%% moves by the sum of the events' counts) and creates no series named after a
%% binary reason.
assert_folds_into_unknown(Event, Counter, Metas) ->
    Before = counter_val(Counter, [<<"unknown">>]),
    %% Each event carries its own count (1, 2, 3, 1, ...): the series moves by the
    %% measured count, not by one per event.
    Counts = [1 + (I rem 3) || I <- lists:seq(0, length(Metas) - 1)],
    [telemetry:execute(Event, #{count => N}, Meta) || {N, Meta} <- lists:zip(Counts, Metas)],
    ?assertEqual(Before + lists:sum(Counts), counter_val(Counter, [<<"unknown">>])),
    [?assertEqual(undefined, prometheus_counter:value(Counter, [Reason]))
     || #{reason := Reason} <- Metas, is_binary(Reason)],
    ok.

%% The scrape output contains every one of Parts.
assert_scrape_has(Parts) ->
    Out = prometheus_text_format:format(),
    [?assertNotEqual(nomatch, binary:match(Out, Part)) || Part <- Parts],
    ok.

%% #5177: every scrape of :9568/metrics returned HTTP 500 from 0.14.0-rc1 to
%% rc3. Five HELP strings in declare_metrics/0 held an em-dash; in a UTF-8
%% source a non-ASCII literal becomes an integer > 255 in the charlist, and
%% prometheus_text_format's iolist_to_binary/1 raised badarg on it, which
%% prometheus_httpd answers with a bare 500 and no log line. No test called
%% the formatter, so nothing caught it. Render the whole registry exactly as
%% a scrape does, and require every HELP line to be ASCII.
metrics_scrape_renders_test_() ->
    {setup,
     fun() ->
        {ok, Started} = application:ensure_all_started(prometheus),
        {ok, Started2} = application:ensure_all_started(telemetry),
        catch telemetry:detach(yuzu_gw_prometheus),
        ok = yuzu_gw_telemetry:setup(),
        Started ++ Started2
     end,
     fun(_) -> catch telemetry:detach(yuzu_gw_prometheus) end,
     [
      {"the text exposition of every declared metric renders without crashing",
       fun() ->
           Out = prometheus_text_format:format(),
           ?assert(is_binary(Out)),
           %% A metric from declare_metrics/0 is in the output, so this
           %% really covered the gateway's own declarations.
           ?assertNotEqual(nomatch,
                           binary:match(Out, <<"# HELP yuzu_gw_cluster_connect_failures_total ">>))
       end},
      {"every HELP line is ASCII (Prometheus help text must be ASCII)",
       fun() ->
           Out = prometheus_text_format:format(),
           Help = [L || L <- binary:split(Out, <<"\n">>, [global]),
                        binary:longest_common_prefix([L, <<"# HELP ">>]) =:= 7],
           ?assertNotEqual([], Help),
           NonAscii = [L || L <- Help, lists:any(fun(B) -> B > 127 end,
                                                 binary_to_list(L))],
           ?assertEqual([], NonAscii)
       end},
      %% #1197: a family that is declared but missing from the scrape, or
      %% missing its help text, would be invisible to every operator.
      {"the three heartbeat-verdict families render with their HELP lines",
       fun() ->
           Out = prometheus_text_format:format(),
           [?assertNotEqual(nomatch, binary:match(Out, Help))
            || Help <- [<<"# HELP yuzu_gw_registration_replay_triggered_total ">>,
                        <<"# HELP yuzu_gw_heartbeat_unknown_truncated_total ">>,
                        <<"# HELP yuzu_gw_heartbeat_verdict_dropped_total ">>]]
       end},
      %% queue_full has two causes; the HELP must name both, or an operator
      %% reading a rising series looks only at the replay queue.
      {"verdict_dropped HELP names both causes of queue_full",
       fun() ->
           Out = prometheus_text_format:format(),
           [?assertNotEqual(nomatch, binary:match(Out, Part))
            || Part <- [<<"queue_full = the replay queue is at its cap, or the upstream ">>,
                        <<"process already holds more than 100 unhandled messages">>]]
       end}
      ,
      %% COD-R04: `stale' is counted for three causes, not one, and a dropped signal is not
      %% promised a replacement (a duplicate current hold and a state that wants no signal get none).
      {"signal_not_sent HELP names every cause of stale and promises no later send",
       fun() ->
           Out = prometheus_text_format:format(),
           [Line] = [L || L <- binary:split(Out, <<"\n">>, [global]),
                          binary:match(L, <<"# HELP yuzu_gw_guardian_signal_not_sent_total ">>) =/= nomatch],
           [?assertNotEqual(nomatch, binary:match(Line, Part))
            || Part <- [<<"no longer names that hold or ask">>, <<"already been written">>,
                        <<"wants no signal">>]],
           ?assertEqual(nomatch, binary:match(Line, <<"later tick sends">>))
       end},
      %% COD-R3-05: recovery follows a counter repair as well as a restart, and a recovered report
      %% may never have been counted accepted: the two families say so, and the scrape carries it.
      {"forward_recovered and forward_accepted HELP name the repair and the uncounted acceptance",
       fun() ->
           Out = prometheus_text_format:format(),
           Help = fun(Name) ->
                      [Line] = [L || L <- binary:split(Out, <<"\n">>, [global]),
                                     binary:match(L, <<"# HELP ", Name/binary, " ">>) =/= nomatch],
                      Line
                  end,
           Recovered = Help(<<"yuzu_gw_guardian_forward_recovered_total">>),
           [?assertNotEqual(nomatch, binary:match(Recovered, Part))
            || Part <- [<<"after it restarted">>, <<"repair of the hold's counters">>,
                        <<"may never have been counted accepted">>]],
           ?assertEqual(nomatch, binary:match(Recovered, <<"after the upstream process restarted">>)),
           Accepted = Help(<<"yuzu_gw_guardian_forward_accepted_total">>),
           [?assertNotEqual(nomatch, binary:match(Accepted, Part))
            || Part <- [<<"counter repair or a restart">>, <<"may never have been counted accepted">>,
                        <<"read above accepted">>]]
       end}
     ]}.

%% #5177 review: yuzu_gw_mgmt_auth_rejected_total's series used to appear only
%% at the first rejection, already at 1, which increase() cannot see, so the
%% first probe per reason never alerted. Every reason must exist at 0 after
%% setup(), and the list must match the reject/1 calls in yuzu_gw_authz.
mgmt_auth_reasons_precreated_test_() ->
    {setup,
     fun() ->
        {ok, S1} = application:ensure_all_started(prometheus),
        {ok, S2} = application:ensure_all_started(telemetry),
        catch telemetry:detach(yuzu_gw_prometheus),
        ok = yuzu_gw_telemetry:setup(),
        S1 ++ S2
     end,
     fun(_) -> catch telemetry:detach(yuzu_gw_prometheus) end,
     [
      {"every rejection reason has a series from startup",
       fun() ->
           Out = prometheus_text_format:format(),
           [?assertNotEqual(nomatch,
                            binary:match(Out, iolist_to_binary(
                              ["yuzu_gw_mgmt_auth_rejected_total{reason=\"",
                               atom_to_binary(R, utf8), "\"}"])))
            || R <- yuzu_gw_telemetry:mgmt_auth_reject_reasons()]
       end},
      {"the admitted counter has a series per method from startup",
       fun() ->
           Out = prometheus_text_format:format(),
           [?assertNotEqual(nomatch,
                            binary:match(Out, iolist_to_binary(
                              ["yuzu_gw_mgmt_auth_admitted_total{method=\"", M, "\"}"])))
            || M <- ["identity", "pin"]]
       end},
      {"an admitted event counts under its own method only",
       fun() ->
           V = fun(M) -> prometheus_counter:value(yuzu_gw_mgmt_auth_admitted_total, [M]) end,
           I0 = V(<<"identity">>), P0 = V(<<"pin">>),
           telemetry:execute([yuzu, gw, mgmt_auth, admitted], #{count => 1}, #{method => identity}),
           ?assertEqual(I0 + 1, V(<<"identity">>)),
           ?assertEqual(P0, V(<<"pin">>)),
           telemetry:execute([yuzu, gw, mgmt_auth, admitted], #{count => 1}, #{method => pin}),
           ?assertEqual(P0 + 1, V(<<"pin">>)),
           ?assertEqual(I0 + 1, V(<<"identity">>))
       end},
      {"the reason list matches every reject/1 call in yuzu_gw_authz",
       fun() ->
           %% Parse the source, not the .beam: under rebar3's cover
           %% compilation the loaded module has no readable beam file.
           Src = filename:join([code:lib_dir(yuzu_gw), "src", "yuzu_gw_authz.erl"]),
           {ok, Forms} = epp:parse_file(Src, []),
           Called = lists:usort(reject_atoms(Forms)),
           ?assertNotEqual([], Called),
           ?assertEqual(Called,
                        lists:usort(yuzu_gw_telemetry:mgmt_auth_reject_reasons()))
       end}
     ]}.

%% yuzu_gw_mgmt_crl_rejected_total (#7070): every reason of the closed set the watcher counts has a
%% series at 0 from startup, the set is fourteen, and the two policy reasons (`unsupported',
%% `validity_too_long') count under their own label rather than being folded into another.
mgmt_crl_reasons_precreated_test_() ->
    {setup,
     fun() ->
        {ok, S1} = application:ensure_all_started(prometheus),
        {ok, S2} = application:ensure_all_started(telemetry),
        catch telemetry:detach(yuzu_gw_prometheus),
        ok = yuzu_gw_telemetry:setup(),
        S1 ++ S2
     end,
     fun(_) -> catch telemetry:detach(yuzu_gw_prometheus) end,
     [{"every reason has a series from startup, and the set is the fourteen",
       fun() ->
           Reasons = yuzu_gw_mgmt_crl_source:reject_reasons(),
           ?assertEqual(14, length(Reasons)),
           ?assertEqual(lists:sort([malformed, unsupported, too_large, unverified, issuer_mismatch,
                                    validity_too_long, future_dated, replay, fetch_timeout,
                                    fetch_connect, fetch_tls, fetch_status, fetch_error,
                                    file_unreadable]),
                        lists:sort(Reasons)),
           Out = prometheus_text_format:format(),
           [?assertNotEqual(nomatch,
                            binary:match(Out, iolist_to_binary(
                              ["yuzu_gw_mgmt_crl_rejected_total{reason=\"",
                               atom_to_binary(R, utf8), "\"}"])))
            || R <- Reasons]
       end},
      {"the two policy reasons count under their own label",
       fun() ->
           V = fun(R) -> prometheus_counter:value(yuzu_gw_mgmt_crl_rejected_total, [R]) end,
           [begin
                B0 = V(atom_to_binary(R, utf8)),
                M0 = V(<<"malformed">>),
                telemetry:execute([yuzu, gw, mgmt_crl, rejected], #{count => 1}, #{reason => R}),
                ?assertEqual(B0 + 1, V(atom_to_binary(R, utf8))),
                ?assertEqual(M0, V(<<"malformed">>))
            end || R <- [unsupported, validity_too_long]]
       end}]}.

%% Every literal atom passed to a local reject/1 call, or returned as a
%% `{reject, Atom}' decision (yuzu_gw_authz hands the latter to reject/1), found
%% in the module's parsed source.
reject_atoms(Term) when is_tuple(Term) ->
    case Term of
        {call, _, {atom, _, reject}, [{atom, _, A}]} -> [A];
        {tuple, _, [{atom, _, reject}, {atom, _, A}]} -> [A];
        _ -> reject_atoms(tuple_to_list(Term))
    end;
reject_atoms(Term) when is_list(Term) ->
    lists:append([reject_atoms(E) || E <- Term]);
reject_atoms(_) -> [].

%% Heartbeat admission counters. Both families must exist at 0 after setup()
%% (a series that first appears already at 1 is invisible to increase()), the
%% reason list must match the reject reasons yuzu_gw_heartbeat_admission can
%% return, and the mismatch family carries event="security" so it routes to
%% the SIEM like the server's own session-binding counters.
heartbeat_admission_series_test_() ->
    {setup,
     fun() ->
        {ok, S1} = application:ensure_all_started(prometheus),
        {ok, S2} = application:ensure_all_started(telemetry),
        catch telemetry:detach(yuzu_gw_prometheus),
        ok = yuzu_gw_telemetry:setup(),
        S1 ++ S2
     end,
     fun(_) -> catch telemetry:detach(yuzu_gw_prometheus) end,
     [
      {"every rejection reason has a series from startup",
       fun() ->
           Out = prometheus_text_format:format(),
           [?assertNotEqual(nomatch,
                            binary:match(Out, iolist_to_binary(
                              ["yuzu_gw_heartbeat_rejected_total{reason=\"",
                               atom_to_binary(R, utf8), "\"} 0"])))
            || R <- yuzu_gw_telemetry:heartbeat_reject_reasons()]
       end},
      {"the mismatch family exists at 0 and carries event=\"security\"",
       fun() ->
           Out = prometheus_text_format:format(),
           ?assertNotEqual(nomatch,
                           binary:match(Out,
                             <<"yuzu_gw_heartbeat_session_mismatch_total{event=\"security\"} 0">>))
       end},
      {"events increment the matching series",
       fun() ->
           Read = fun(Name, Labels) ->
               prometheus_counter:value(Name, Labels)
           end,
           B1 = Read(yuzu_gw_heartbeat_rejected_total, [<<"unknown_session">>]),
           B2 = Read(yuzu_gw_heartbeat_session_mismatch_total, [<<"security">>]),
           telemetry:execute([yuzu, gw, heartbeat, rejected], #{count => 1},
                             #{reason => unknown_session}),
           telemetry:execute([yuzu, gw, heartbeat, session_mismatch], #{count => 1}, #{}),
           ?assertEqual(B1 + 1,
                        Read(yuzu_gw_heartbeat_rejected_total, [<<"unknown_session">>])),
           ?assertEqual(B2 + 1,
                        Read(yuzu_gw_heartbeat_session_mismatch_total, [<<"security">>]))
       end},
      {"the reason list matches every reject reason in yuzu_gw_heartbeat_admission",
       fun() ->
           Src = filename:join([code:lib_dir(yuzu_gw), "src",
                                "yuzu_gw_heartbeat_admission.erl"]),
           {ok, Forms} = epp:parse_file(Src, []),
           Returned = lists:usort(admission_reject_atoms(Forms)),
           ?assertNotEqual([], Returned),
           %% connection_mismatch is its own family, so it is not a `reason'.
           ?assertEqual(lists:usort([connection_mismatch |
                                     yuzu_gw_telemetry:heartbeat_reject_reasons()]),
                        Returned),
           %% The inventory family has no separate security family: every
           %% reason, connection_mismatch included, is a `reason' there.
           ?assertEqual(Returned,
                        lists:usort(yuzu_gw_telemetry:inventory_reject_reasons()))
       end},
      {"every inventory rejection reason has a series from startup (#5695)",
       fun() ->
           Out = prometheus_text_format:format(),
           [?assertNotEqual(nomatch,
                            binary:match(Out, iolist_to_binary(
                              ["yuzu_gw_inventory_rejected_total{reason=\"",
                               atom_to_binary(R, utf8), "\"} 0"])))
            || R <- yuzu_gw_telemetry:inventory_reject_reasons()]
       end},
      {"an inventory rejection event increments its reason's series",
       fun() ->
           Read = fun(R) -> prometheus_counter:value(yuzu_gw_inventory_rejected_total, [R]) end,
           B = Read(<<"connection_mismatch">>),
           telemetry:execute([yuzu, gw, inventory, rejected], #{count => 1},
                             #{reason => connection_mismatch}),
           ?assertEqual(B + 1, Read(<<"connection_mismatch">>))
       end}
     ]}.

%% Every literal atom A in a `{reject, A}' tuple expression in the parsed source.
admission_reject_atoms(Term) when is_tuple(Term) ->
    case Term of
        {tuple, _, [{atom, _, reject}, {atom, _, A}]} -> [A];
        _ -> admission_reject_atoms(tuple_to_list(Term))
    end;
admission_reject_atoms(Term) when is_list(Term) ->
    lists:append([admission_reject_atoms(E) || E <- Term]);
admission_reject_atoms(_) -> [].

%% #1197: the heartbeat-verdict families. Real telemetry:execute through
%% the real handler (the producers' own tests mock telemetry entirely, which
%% cannot see a missing handler clause or a missing ?EVENTS entry, see the
%% notify_dropped precedent at the top of this file). The labelled series must
%% exist at 0 straight after setup(), or the first increment is invisible to
%% increase(). The labels in the events are atoms, like the heartbeat
%% admission events above.
verdict_families_test_() ->
    {setup,
     fun() ->
        {ok, S1} = application:ensure_all_started(prometheus),
        {ok, S2} = application:ensure_all_started(telemetry),
        catch telemetry:detach(yuzu_gw_prometheus),
        ok = yuzu_gw_telemetry:setup(),
        S1 ++ S2
     end,
     fun(_) -> catch telemetry:detach(yuzu_gw_prometheus) end,
     [
      {"every verdict series exists from startup",
       fun() ->
           Out = prometheus_text_format:format(),
           [?assertNotEqual(nomatch, binary:match(Out, Line))
            || Line <- [<<"yuzu_gw_registration_replay_triggered_total{trigger=\"breaker\"} ">>,
                        <<"yuzu_gw_registration_replay_triggered_total{trigger=\"heartbeat\"} ">>,
                        <<"yuzu_gw_registration_replay_triggered_total{trigger=\"server_lost_state\"} ">>,
                        <<"yuzu_gw_registration_replay_triggered_total{trigger=\"manual\"} ">>,
                        <<"yuzu_gw_heartbeat_unknown_truncated_total ">>,
                        <<"yuzu_gw_heartbeat_verdict_dropped_total{reason=\"malformed\"} ">>,
                        <<"yuzu_gw_heartbeat_verdict_dropped_total{reason=\"not_local\"} ">>,
                        <<"yuzu_gw_heartbeat_verdict_dropped_total{reason=\"circuit_open\"} ">>,
                        <<"yuzu_gw_heartbeat_verdict_dropped_total{reason=\"queue_full\"} ">>]]
       end},
      {"registration_replay_triggered moves the series of its trigger only",
       fun() ->
           Read = fun(T) -> prometheus_counter:value(yuzu_gw_registration_replay_triggered_total, [T]) end,
           H0 = Read(<<"heartbeat">>), B0 = Read(<<"breaker">>),
           telemetry:execute([yuzu, gw, upstream, registration_replay_triggered],
                             #{count => 1}, #{trigger => heartbeat}),
           ?assertEqual({H0 + 1, B0}, {Read(<<"heartbeat">>), Read(<<"breaker">>)}),
           telemetry:execute([yuzu, gw, upstream, registration_replay_triggered],
                             #{count => 1}, #{trigger => breaker}),
           ?assertEqual({H0 + 1, B0 + 1}, {Read(<<"heartbeat">>), Read(<<"breaker">>)}),
           S0 = Read(<<"server_lost_state">>), M0 = Read(<<"manual">>),
           telemetry:execute([yuzu, gw, upstream, registration_replay_triggered],
                             #{count => 1}, #{trigger => server_lost_state}),
           telemetry:execute([yuzu, gw, upstream, registration_replay_triggered],
                             #{count => 1}, #{trigger => manual}),
           ?assertEqual({S0 + 1, M0 + 1}, {Read(<<"server_lost_state">>), Read(<<"manual">>)})
       end},
      {"a trigger or reason outside the closed set goes to unknown and the handler stays attached",
       fun() ->
           Read = fun(Name, L) ->
               case prometheus_counter:value(Name, [L]) of
                   undefined -> 0;
                   V         -> V
               end
           end,
           Replay = yuzu_gw_registration_replay_triggered_total,
           Dropped = yuzu_gw_heartbeat_verdict_dropped_total,
           R0 = Read(Replay, <<"unknown">>), D0 = Read(Dropped, <<"unknown">>),
           Bad = [<<"binary">>, "string", 42, {tuple}, [list], not_in_the_set],
           [begin
                telemetry:execute([yuzu, gw, upstream, registration_replay_triggered],
                                  #{count => 1}, #{trigger => B}),
                telemetry:execute([yuzu, gw, heartbeat, verdict_dropped],
                                  #{count => 2}, #{reason => B})
            end || B <- Bad],
           %% A missing label falls to unknown too.
           telemetry:execute([yuzu, gw, upstream, registration_replay_triggered],
                             #{count => 1}, #{}),
           telemetry:execute([yuzu, gw, heartbeat, verdict_dropped], #{count => 2}, #{}),
           N = length(Bad),
           ?assertEqual({R0 + N + 1, D0 + 2 * (N + 1)},
                        {Read(Replay, <<"unknown">>), Read(Dropped, <<"unknown">>)}),
           %% The handler was not detached by any of them: the closed series still move.
           H0 = Read(Replay, <<"heartbeat">>),
           telemetry:execute([yuzu, gw, upstream, registration_replay_triggered],
                             #{count => 1}, #{trigger => heartbeat}),
           ?assertEqual(H0 + 1, Read(Replay, <<"heartbeat">>)),
           ?assert(lists:any(fun(#{id := Id}) -> Id =:= yuzu_gw_prometheus;
                                (_) -> false end,
                             telemetry:list_handlers([yuzu, gw, upstream,
                                                      registration_replay_triggered])))
       end},
      {"unknown_truncated moves the unlabelled counter",
       fun() ->
           V0 = prometheus_counter:value(yuzu_gw_heartbeat_unknown_truncated_total),
           telemetry:execute([yuzu, gw, heartbeat, unknown_truncated], #{count => 1}, #{}),
           ?assertEqual(V0 + 1, prometheus_counter:value(yuzu_gw_heartbeat_unknown_truncated_total))
       end},
      {"verdict_dropped adds its count to the series of its reason only",
       fun() ->
           Reasons = [malformed, not_local, circuit_open, queue_full],
           Read = fun(R) ->
               prometheus_counter:value(yuzu_gw_heartbeat_verdict_dropped_total,
                                        [atom_to_binary(R, utf8)])
           end,
           Before = [Read(R) || R <- Reasons],
           [telemetry:execute([yuzu, gw, heartbeat, verdict_dropped],
                              #{count => N}, #{reason => R})
            || {R, N} <- lists:zip(Reasons, [3, 4096, 2, 1])],
           ?assertEqual([B + N || {B, N} <- lists:zip(Before, [3, 4096, 2, 1])],
                        [Read(R) || R <- Reasons])
       end},
      {"every buffer_dropped reason exists at 0 from startup",
       fun() ->
           Out = prometheus_text_format:format(),
           [?assertNotEqual(nomatch,
                            binary:match(Out, iolist_to_binary(
                                ["yuzu_gw_heartbeat_buffer_dropped_total{reason=\"",
                                 R, "\"} "])))
            || R <- ["buffer_full", "snapshot_oversize", "snapshot_evicted",
                     "heartbeat_oversize", "heartbeat_invalid", "chunk_rejected"]]
       end},
      {"buffer_dropped adds to the series of its reason only, an unknown reason "
       "goes to unknown",
       fun() ->
           Reasons = [buffer_full, snapshot_oversize, snapshot_evicted,
                      heartbeat_oversize, heartbeat_invalid, chunk_rejected,
                      unknown],
           %% The unknown series is not pre-seeded: absent reads as 0.
           Read = fun(R) ->
               case prometheus_counter:value(yuzu_gw_heartbeat_buffer_dropped_total,
                                             [atom_to_binary(R, utf8)]) of
                   undefined -> 0;
                   V         -> V
               end
           end,
           Counts = [1, 2, 3, 4, 5, 6, 7],
           Before = [Read(R) || R <- Reasons],
           [telemetry:execute([yuzu, gw, heartbeat, buffer_dropped],
                              #{count => N}, #{reason => R})
            || {R, N} <- lists:zip(lists:droplast(Reasons), lists:droplast(Counts))],
           %% A reason outside the closed set is folded into unknown.
           telemetry:execute([yuzu, gw, heartbeat, buffer_dropped],
                             #{count => 7}, #{reason => not_a_reason}),
           ?assertEqual([B + N || {B, N} <- lists:zip(Before, Counts)],
                        [Read(R) || R <- Reasons])
       end},
      %% Characterisation, not new behaviour: it passes without the verdict
      %% replay and pins what it relies on, that the depth reports it adds
      %% with replayed=0 (on append, skip and abort) move the gauge and leave
      %% the replay counter.
      {"a registration_replay event with replayed=0 sets the depth and adds no replay",
       fun() ->
           C0 = prometheus_counter:value(yuzu_gw_registration_replay_total, []),
           telemetry:execute([yuzu, gw, upstream, registration_replay],
                             #{replayed => 0, queue_depth => 7}, #{}),
           ?assertEqual(C0, prometheus_counter:value(yuzu_gw_registration_replay_total, [])),
           ?assertEqual(7, prometheus_gauge:value(yuzu_gw_registration_replay_queue_depth, [node()]))
       end}
     ]}.

%% The slow-server metrics (yuzu_gw_upstream_pressure): present from the first
%% scrape, driven by the two events, and the per-lane series exist for the closed
%% set of lanes the sampler can name.
backpressure_metrics_test_() ->
    Seconds = yuzu_gw_upstream_backpressure_seconds_total,
    Lane = yuzu_gw_upstream_lane_saturated_seconds_total,
    LaneValue = fun(L) -> prometheus_counter:value(Lane, [L]) end,
    {setup,
     fun() ->
        {ok, Started} = application:ensure_all_started(prometheus),
        {ok, Started2} = application:ensure_all_started(telemetry),
        catch telemetry:detach(yuzu_gw_prometheus),
        _ = prometheus_counter:deregister(Seconds),
        _ = prometheus_counter:deregister(Lane),
        ok = yuzu_gw_telemetry:setup(),
        Started ++ Started2
     end,
     fun(_) -> catch telemetry:detach(yuzu_gw_prometheus) end,
     [
      {"every series exists straight after setup, at zero",
       fun() ->
           ?assertEqual(0, prometheus_counter:value(Seconds, [])),
           ?assertEqual([guardian, notify, permits], lists:sort(yuzu_gw_upstream_pressure:lanes())),
           [?assertEqual(0, LaneValue(atom_to_binary(L, utf8))) || L <- yuzu_gw_upstream_pressure:lanes()],
           ?assertEqual(0.0, prometheus_gauge:value(yuzu_gw_upstream_backpressure_duty_cycle, [])),
           ?assertEqual(0, prometheus_gauge:value(yuzu_gw_upstream_slow, []))
       end},
      {"the scrape carries all four metrics with their types",
       fun() ->
           Out = prometheus_text_format:format(),
           [?assertNotEqual(nomatch, binary:match(Out, <<"# TYPE ", N/binary, " ", T/binary>>))
            || {N, T} <- [{<<"yuzu_gw_upstream_backpressure_seconds_total">>, <<"counter">>},
                          {<<"yuzu_gw_upstream_lane_saturated_seconds_total">>, <<"counter">>},
                          {<<"yuzu_gw_upstream_backpressure_duty_cycle">>, <<"gauge">>},
                          {<<"yuzu_gw_upstream_slow">>, <<"gauge">>}]],
           ?assertNotEqual(nomatch,
                           binary:match(Out, <<"yuzu_gw_upstream_lane_saturated_seconds_total{lane=\"permits\"} ">>))
       end},
      {"the counter event adds its milliseconds as seconds, per lane and for the whole",
       fun() ->
           S0 = prometheus_counter:value(Seconds, []),
           {Se0, N0, G0} = {LaneValue(<<"permits">>), LaneValue(<<"notify">>), LaneValue(<<"guardian">>)},
           telemetry:execute([yuzu, gw, upstream, backpressure],
                             #{any_ms => 1500, permits_ms => 1000, notify_ms => 1500, guardian_ms => 0}, #{}),
           ?assert(abs(prometheus_counter:value(Seconds, []) - (S0 + 1.5)) < 1.0e-9),
           ?assert(abs(LaneValue(<<"permits">>) - (Se0 + 1.0)) < 1.0e-9),
           ?assert(abs(LaneValue(<<"notify">>) - (N0 + 1.5)) < 1.0e-9),
           ?assert(G0 == LaneValue(<<"guardian">>))
       end},
      {"the state event sets both gauges, and a later one replaces them",
       fun() ->
           telemetry:execute([yuzu, gw, upstream, backpressure_state],
                             #{duty_cycle => 0.75, slow => 1}, #{}),
           ?assertEqual(0.75, prometheus_gauge:value(yuzu_gw_upstream_backpressure_duty_cycle, [])),
           ?assertEqual(1, prometheus_gauge:value(yuzu_gw_upstream_slow, [])),
           telemetry:execute([yuzu, gw, upstream, backpressure_state],
                             #{duty_cycle => 0.1, slow => 0}, #{}),
           ?assertEqual(0.1, prometheus_gauge:value(yuzu_gw_upstream_backpressure_duty_cycle, [])),
           ?assertEqual(0, prometheus_gauge:value(yuzu_gw_upstream_slow, []))
       end}
     ]}.

%% #4632: the notify pending store's gauges and the coalesced counter. Same
%% blind spot as notify_dropped above: the producer's own tests mock telemetry,
%% so only a real telemetry:execute through the real attached handler can see a
%% missing ?EVENTS entry, handler clause or declaration. The series are removed
%% before setup() so "exists at 0" proves the pre-seed, not an earlier test's
%% increment (the registry is shared across test modules in one VM).
notify_queue_families_test_() ->
    {setup,
     fun() ->
        {ok, S1} = application:ensure_all_started(prometheus),
        {ok, S2} = application:ensure_all_started(telemetry),
        catch telemetry:detach(yuzu_gw_prometheus),
        catch prometheus_gauge:remove(yuzu_gw_upstream_notify_pending, [node()]),
        catch prometheus_gauge:remove(yuzu_gw_upstream_notify_inflight, [node()]),
        catch prometheus_counter:remove(yuzu_gw_upstream_notify_coalesced_total, []),
        catch prometheus_counter:remove(yuzu_gw_upstream_notify_dropped_total,
                                        [<<"at_capacity">>]),
        catch prometheus_counter:remove(yuzu_gw_upstream_notify_dropped_total,
                                        [<<"unknown">>]),
        ok = yuzu_gw_telemetry:setup(),
        S1 ++ S2
     end,
     fun(_) -> catch telemetry:detach(yuzu_gw_prometheus) end,
     [
      {"every notify series exists at 0 straight after setup",
       fun() ->
           ?assertEqual(0, prometheus_gauge:value(yuzu_gw_upstream_notify_pending, [node()])),
           ?assertEqual(0, prometheus_gauge:value(yuzu_gw_upstream_notify_inflight, [node()])),
           ?assertEqual(0, prometheus_counter:value(yuzu_gw_upstream_notify_coalesced_total, [])),
           ?assertEqual(0, prometheus_counter:value(yuzu_gw_upstream_notify_dropped_total,
                                                    [<<"at_capacity">>])),
           ?assertEqual(0, prometheus_counter:value(yuzu_gw_upstream_notify_dropped_total,
                                                    [<<"unknown">>]))
       end},
      {"a notify_queue event sets both gauges and a later zero event returns them to 0",
       fun() ->
           telemetry:execute([yuzu, gw, upstream, notify_queue],
                             #{pending => 3, inflight => 7}, #{}),
           ?assertEqual(3, prometheus_gauge:value(yuzu_gw_upstream_notify_pending, [node()])),
           ?assertEqual(7, prometheus_gauge:value(yuzu_gw_upstream_notify_inflight, [node()])),
           telemetry:execute([yuzu, gw, upstream, notify_queue],
                             #{pending => 0, inflight => 0}, #{}),
           ?assertEqual(0, prometheus_gauge:value(yuzu_gw_upstream_notify_pending, [node()])),
           ?assertEqual(0, prometheus_gauge:value(yuzu_gw_upstream_notify_inflight, [node()]))
       end},
      {"a notify_coalesced event increments the unlabelled counter",
       fun() ->
           C0 = prometheus_counter:value(yuzu_gw_upstream_notify_coalesced_total, []),
           telemetry:execute([yuzu, gw, upstream, notify_coalesced], #{count => 1}, #{}),
           ?assertEqual(C0 + 1,
                        prometheus_counter:value(yuzu_gw_upstream_notify_coalesced_total, []))
       end},
      {"the scrape renders every notify family with its HELP line and series",
       fun() ->
           Node = atom_to_binary(node(), utf8),
           assert_scrape_has([<<"# HELP yuzu_gw_upstream_notify_pending ">>,
                              <<"# HELP yuzu_gw_upstream_notify_inflight ">>,
                              <<"# HELP yuzu_gw_upstream_notify_coalesced_total ">>,
                              <<"# HELP yuzu_gw_upstream_notify_dropped_total ">>,
                              <<"yuzu_gw_upstream_notify_pending{node=\"", Node/binary, "\"} ">>,
                              <<"yuzu_gw_upstream_notify_inflight{node=\"", Node/binary, "\"} ">>,
                              <<"yuzu_gw_upstream_notify_coalesced_total ">>,
                              <<"yuzu_gw_upstream_notify_dropped_total{reason=\"at_capacity\"} ">>,
                              <<"yuzu_gw_upstream_notify_dropped_total{reason=\"unknown\"} ">>])
       end}
     ]}.

%% #4632 round 4: the edge refusal counter and the pre-seeded error codes. Same
%% blind spot as notify_dropped above, so the events go through the real
%% handler, and the series are removed before setup() so "exists at 0" proves
%% the pre-seed and not an earlier test's increment.
-define(RPC_ERROR_SEEDS,
        [{<<"register">>, <<"encode">>}, {<<"register">>, <<"exception">>},
         {<<"inventory">>, <<"encode">>}, {<<"inventory">>, <<"exception">>},
         {<<"notify_stream">>, <<"encode">>}, {<<"notify_stream">>, <<"exception">>},
         {<<"guardian">>, <<"encode">>}, {<<"guardian">>, <<"exception">>},
         %% A batch heartbeat marshal failure is counted as code="exception",
         %% so only exception is seeded for it.
         {<<"batch_heartbeat">>, <<"exception">>}]).
%% Pairs that must NOT exist after setup(): a status code is a server answer, and
%% a batch heartbeat marshal failure is code="exception", never "encode".
-define(RPC_ERROR_NOT_SEEDED,
        [{N, C} || N <- [<<"register">>, <<"inventory">>, <<"notify_stream">>,
                         <<"guardian">>, <<"batch_heartbeat">>],
                   C <- [<<"14">>, <<"13">>, <<"3">>, <<"9">>, <<"8">>]]
        ++ [{<<"batch_heartbeat">>, <<"encode">>}]).

register_refused_families_test_() ->
    {setup,
     fun() ->
        {ok, S1} = application:ensure_all_started(prometheus),
        {ok, S2} = application:ensure_all_started(telemetry),
        catch telemetry:detach(yuzu_gw_prometheus),
        [catch prometheus_counter:remove(yuzu_gw_register_refused_total, [R])
         || R <- [<<"agent_id_length">>, <<"unknown">>, <<"other_reason">>]],
        %% Other modules of this VM leave series behind (the registry is
        %% shared), so every pair this module asserts on is removed first.
        [catch prometheus_counter:remove(yuzu_gw_upstream_rpc_errors_total, [N, C])
         || {N, C} <- ?RPC_ERROR_SEEDS ++ ?RPC_ERROR_NOT_SEEDED],
        ok = yuzu_gw_telemetry:setup(),
        S1 ++ S2
     end,
     fun(_) -> catch telemetry:detach(yuzu_gw_prometheus) end,
     [
      {"both refusal series exist at 0 straight after setup and no other series does",
       fun() ->
           ?assertEqual(0, prometheus_counter:value(yuzu_gw_register_refused_total,
                                                    [<<"agent_id_length">>])),
           ?assertEqual(0, prometheus_counter:value(yuzu_gw_register_refused_total,
                                                    [<<"unknown">>])),
           ?assertEqual(undefined, prometheus_counter:value(yuzu_gw_register_refused_total,
                                                            [<<"other_reason">>]))
       end},
      {"a refusal moves the agent_id_length series only, whether the reason is a binary or an atom",
       fun() ->
           L0 = counter_val(yuzu_gw_register_refused_total, [<<"agent_id_length">>]),
           U0 = counter_val(yuzu_gw_register_refused_total, [<<"unknown">>]),
           telemetry:execute([yuzu, gw, register, refused], #{count => 1},
                             #{reason => <<"agent_id_length">>}),
           telemetry:execute([yuzu, gw, register, refused], #{count => 1},
                             #{reason => agent_id_length}),
           ?assertEqual({L0 + 2, U0},
                        {counter_val(yuzu_gw_register_refused_total, [<<"agent_id_length">>]),
                         counter_val(yuzu_gw_register_refused_total, [<<"unknown">>])})
       end},
      {"a reason outside the closed set, a missing reason and a non-binary reason fold into "
       "unknown and create no series of their own",
       fun() ->
           assert_folds_into_unknown([yuzu, gw, register, refused],
                                     yuzu_gw_register_refused_total,
                                     [#{reason => <<"other_reason">>},
                                      #{},
                                      #{reason => {not_a, label}}])
       end},
      {"every error code the gateway can emit locally exists at 0 for each RPC name that can emit it",
       fun() ->
           [?assertEqual({N, C, 0}, {N, C, prometheus_counter:value(
                                               yuzu_gw_upstream_rpc_errors_total, [N, C])})
            || {N, C} <- ?RPC_ERROR_SEEDS]
       end},
      {"no other code is pre-seeded for an RPC name",
       fun() ->
           [?assertEqual({N, C, undefined},
                         {N, C, prometheus_counter:value(yuzu_gw_upstream_rpc_errors_total,
                                                         [N, C])})
            || {N, C} <- ?RPC_ERROR_NOT_SEEDED]
       end},
      {"the scrape renders the refusal family and the seeded error series",
       fun() ->
           assert_scrape_has([<<"# HELP yuzu_gw_register_refused_total ">>,
                              <<"yuzu_gw_register_refused_total{reason=\"agent_id_length\"} ">>,
                              <<"yuzu_gw_register_refused_total{reason=\"unknown\"} ">>,
                              <<"yuzu_gw_upstream_rpc_errors_total{rpc_name=\"register\",code=\"encode\"} ">>,
                              <<"yuzu_gw_upstream_rpc_errors_total{rpc_name=\"inventory\",code=\"exception\"} ">>,
                              <<"yuzu_gw_upstream_rpc_errors_total{rpc_name=\"batch_heartbeat\",code=\"exception\"} ">>])
       end}
     ]}.

%% The bound on owner starts in flight (yuzu_gw_owner_admission): the shedding
%% reason of the Register refusal counter and the stale-start counter exist at
%% 0 after setup and move one series each.
owner_start_bound_families_test_() ->
    {setup,
     fun() ->
        {ok, S1} = application:ensure_all_started(prometheus),
        {ok, S2} = application:ensure_all_started(telemetry),
        catch telemetry:detach(yuzu_gw_prometheus),
        ok = yuzu_gw_telemetry:setup(),
        S1 ++ S2
     end,
     fun(_) -> catch telemetry:detach(yuzu_gw_prometheus) end,
     [
      {"the shedding series exist after setup",
       fun() ->
           ?assert(is_integer(prometheus_counter:value(yuzu_gw_register_refused_total,
                                                       [<<"owner_start_backlog">>]))),
           ?assert(is_integer(prometheus_counter:value(yuzu_gw_agent_stale_starts_total, []))),
           ?assertEqual(0, prometheus_gauge:value(yuzu_gw_owner_starts_inflight, []))
       end},
      {"the starts in flight are a gauge that follows its event",
       fun() ->
           telemetry:execute([yuzu, gw, owner_starts, in_flight], #{count => 7}, #{}),
           ?assertEqual(7, prometheus_gauge:value(yuzu_gw_owner_starts_inflight, [])),
           telemetry:execute([yuzu, gw, owner_starts, in_flight], #{count => 0}, #{}),
           ?assertEqual(0, prometheus_gauge:value(yuzu_gw_owner_starts_inflight, []))
       end},
      {"the shedding reason moves its own Register series",
       fun() ->
           Read = fun() -> [counter_val(yuzu_gw_register_refused_total, [R])
                            || R <- [<<"owner_start_backlog">>, <<"agent_id_length">>,
                                     <<"unknown">>]]
                  end,
           [B0, L0, U0] = Read(),
           telemetry:execute([yuzu, gw, register, refused], #{count => 1},
                             #{reason => owner_start_backlog}),
           ?assertEqual([B0 + 1, L0, U0], Read())
       end},
      {"a stale start is counted",
       fun() ->
           S0 = counter_val(yuzu_gw_agent_stale_starts_total, []),
           telemetry:execute([yuzu, gw, agent, stale_start], #{count => 1}, #{}),
           ?assertEqual(S0 + 1, counter_val(yuzu_gw_agent_stale_starts_total, []))
       end},
      {"the scrape renders the new families (ASCII help text)",
       fun() ->
           assert_scrape_has([<<"yuzu_gw_register_refused_total{reason=\"owner_start_backlog\"} ">>,
                              <<"# HELP yuzu_gw_agent_stale_starts_total ">>,
                              <<"yuzu_gw_owner_starts_inflight ">>,
                              <<"owner starts in flight are at or above">>])
       end}
     ]}.

%% S3: the breaker transition counter is pre-seeded for its three states, for
%% every upstream endpoint (#5648: the counter is labelled by endpoint; with no
%% upstream_client configured there is the one endpoint `default'). A series born
%% at 1 is invisible to increase(), so without the seed the first open of a fresh
%% gateway process (a crash-looping gateway opens only once per life) never raised
%% YuzuGatewayUpstreamCircuitOpened. The series are removed before setup() so
%% "exists at 0" proves the seed, not an earlier increment.
circuit_transitions_seeded_test_() ->
    States = [<<"closed">>, <<"open">>, <<"half_open">>],
    Endpoint = <<"default">>,
    {setup,
     fun() ->
        {ok, S1} = application:ensure_all_started(prometheus),
        {ok, S2} = application:ensure_all_started(telemetry),
        catch telemetry:detach(yuzu_gw_prometheus),
        [catch prometheus_counter:remove(yuzu_gw_upstream_circuit_transitions_total, [Endpoint, S])
         || S <- States],
        ok = yuzu_gw_telemetry:setup(),
        S1 ++ S2
     end,
     fun(_) -> catch telemetry:detach(yuzu_gw_prometheus) end,
     [
      {"closed, open and half_open exist at 0 straight after setup",
       fun() ->
           [?assertEqual({S, 0},
                         {S, prometheus_counter:value(yuzu_gw_upstream_circuit_transitions_total,
                                                      [Endpoint, S])})
            || S <- States]
       end},
      {"the first open of the process moves the seeded series 0 -> 1",
       fun() ->
           telemetry:execute([yuzu, gw, upstream, circuit_state], #{count => 1},
                             #{state => <<"open">>, endpoint => Endpoint}),
           ?assertEqual(1, prometheus_counter:value(yuzu_gw_upstream_circuit_transitions_total,
                                                    [Endpoint, <<"open">>])),
           assert_scrape_has(
             [<<"yuzu_gw_upstream_circuit_transitions_total{endpoint=\"default\",state=\"closed\"} 0">>,
              <<"yuzu_gw_upstream_circuit_transitions_total{endpoint=\"default\",state=\"half_open\"} 0">>,
              <<"yuzu_gw_upstream_circuit_transitions_total{endpoint=\"default\",state=\"open\"} 1">>])
       end}
     ]}.

%% Certificate rotation and expiry gauges. The rotation timestamp is seeded at
%% 0 (the YuzuGatewayMgmtPinMismatch alert reads 0 as "no rotation observed",
%% so a seeded series must not suppress it); the per-file gauges are set by
%% the watcher's [yuzu, gw, cert_file, state] event. An event without a
%% notAfter (nothing has ever been read from the file) leaves the expiry gauge
%% as it is while the readable gauge drops to 0.
cert_gauges_test_() ->
    Labels = [<<"listener">>, <<"telemetry_test">>],
    {setup,
     fun() ->
        {ok, S1} = application:ensure_all_started(prometheus),
        {ok, S2} = application:ensure_all_started(telemetry),
        catch telemetry:detach(yuzu_gw_prometheus),
        catch prometheus_gauge:remove(yuzu_gw_mgmt_pin_rotated_timestamp_seconds, []),
        ok = yuzu_gw_telemetry:setup(),
        S1 ++ S2
     end,
     fun(_) ->
        catch prometheus_gauge:remove(yuzu_gw_cert_expiry_timestamp_seconds, Labels),
        catch prometheus_gauge:remove(yuzu_gw_cert_file_readable, Labels),
        catch telemetry:detach(yuzu_gw_prometheus)
     end,
     [
      {"the rotation timestamp exists at 0 straight after setup",
       fun() ->
           %% prometheus_gauge stores a float: compare numerically
           ?assert(0 == prometheus_gauge:value(yuzu_gw_mgmt_pin_rotated_timestamp_seconds, []))
       end},
      {"a rotation event sets the rotation timestamp",
       fun() ->
           telemetry:execute([yuzu, gw, mgmt_pins, rotated], #{system_time => 1760000000}, #{}),
           ?assert(1760000000 ==
                       prometheus_gauge:value(yuzu_gw_mgmt_pin_rotated_timestamp_seconds, []))
       end},
      {"a cert_file state event sets readable and expiry; one without notAfter keeps the expiry",
       fun() ->
           Meta = #{role => <<"listener">>, name => <<"telemetry_test">>},
           telemetry:execute([yuzu, gw, cert_file, state],
                             #{readable => 1, not_after => 1900000000}, Meta),
           ?assert(1 == prometheus_gauge:value(yuzu_gw_cert_file_readable, Labels)),
           ?assert(1900000000 ==
                       prometheus_gauge:value(yuzu_gw_cert_expiry_timestamp_seconds, Labels)),
           telemetry:execute([yuzu, gw, cert_file, state], #{readable => 0}, Meta),
           ?assert(0 == prometheus_gauge:value(yuzu_gw_cert_file_readable, Labels)),
           ?assert(1900000000 ==
                       prometheus_gauge:value(yuzu_gw_cert_expiry_timestamp_seconds, Labels)),
           assert_scrape_has(
             [<<"# HELP yuzu_gw_mgmt_pin_rotated_timestamp_seconds ">>,
              <<"# HELP yuzu_gw_cert_expiry_timestamp_seconds ">>,
              <<"# HELP yuzu_gw_cert_file_readable ">>,
              <<"yuzu_gw_cert_expiry_timestamp_seconds{role=\"listener\",name=\"telemetry_test\"} 1900000000">>])
       end},
      {"an event with an unknown expiry removes the expiry series; readable stays as sent",
       fun() ->
           %% A file that now holds a certificate whose notAfter cannot be
           %% parsed: the old value would describe a certificate no longer
           %% there, so the series goes (unknown), and the file is readable.
           Meta = #{role => <<"listener">>, name => <<"telemetry_test">>},
           telemetry:execute([yuzu, gw, cert_file, state],
                             #{readable => 1, not_after => 1900000000}, Meta),
           telemetry:execute([yuzu, gw, cert_file, state],
                             #{readable => 1, expiry_unknown => 1}, Meta),
           ?assert(1 == prometheus_gauge:value(yuzu_gw_cert_file_readable, Labels)),
           ?assertEqual(undefined,
                        prometheus_gauge:value(yuzu_gw_cert_expiry_timestamp_seconds, Labels))
       end}
     ]}.
