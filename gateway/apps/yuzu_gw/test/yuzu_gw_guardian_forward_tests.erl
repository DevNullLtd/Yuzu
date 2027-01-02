%%%-------------------------------------------------------------------
%%% @doc EUnit tests for the Guardian forward HOLD in yuzu_gw_upstream: a
%%% Guardian drift event is held in the supervisor-owned table
%%% (yuzu_gw_guardian_store), sent one per agent in order under a drain window,
%%% retried by the rules of its result, and counted by reason when it is given up.
%%%
%%% The client (yuzu_grpc_client:unary/5) is mocked with a behaviour fun the test
%%% sets, so a result sequence is a list of answers, not a wall-clock event. The
%%% store table is owned by a helper process the test starts (as yuzu_gw_sup owns
%%% it in production), so killing the upstream process leaves the table as it was.
%%% Counters are read from the real telemetry events through a handler that counts
%%% them in an ETS table. Waits are polls for a condition, never a fixed sleep for
%%% an effect; the backoff of a retry (0.25 s at least) is real time, and a test
%%% that needs several retries puts the held entries back in the index at once
%%% (expedite/0) instead of waiting out the doubling.
%%%
%%% The wake-up cast carries the sequence number and the agent id, never the frame
%%% (held_frames_are_never_in_the_mailbox_or_the_state).
%%%
%%% A test of several endpoints restarts the upstream process with a two-endpoint
%%% `upstream_client' (two_endpoints/0) and sets an endpoint-aware behaviour
%%% (ep_behave/1): the mock then picks an endpoint the way the client does (round robin
%%% over the ones the call does not avoid) and answers {endpoint, E, Result}.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_guardian_forward_tests).
-include_lib("eunit/include/eunit.hrl").

-export([mock_unary/5, handle_telemetry/4, handle_gate_reason/4]).

-define(CALLS, yuzu_gw_gf_calls).     %% {CallNo, AgentId, Frame}, one per forward RPC
-define(CNT, yuzu_gw_gf_counters).    %% {Key, N}; Key = {Name} | {Name, Reason}
-define(KEYS, [circuit_breaker_failure_threshold, circuit_breaker_reset_timeout_ms,
               circuit_breaker_max_reset_timeout_ms, guardian_forward_max_inflight,
               guardian_hold_max, guardian_hold_max_bytes, guardian_hold_max_per_agent,
               guardian_hold_ttl_ms, upstream_idle_probe, upstream_rpc_timeout_ms,
               upstream_client, heartbeat_batch_interval_ms]).
-define(EVENTS, [forward_accepted, forward_delivered, forward_retried, forward_returned,
                 forward_lost, forward_recovered, forward_held, forward_dropped]).
%% Mirror of yuzu_gw_upstream's ?GUARDIAN_ANSWERED_LIMIT and ?MAX_GUARDIAN_INFLIGHT.
-define(ANSWERED_LIMIT, 8).
-define(MAX_INFLIGHT, 50).

guardian_forward_test_() ->
    {foreach,
     fun setup/0,
     fun cleanup/1,
     [
      {"a forward is accepted, sent once with its agent and frame, and delivered",
       fun delivered_once/0},
      {"an OK with no acknowledged field is delivered (an old server)", fun ok_without_a_field/0},
      {"held at the in-flight limit, then every held forward is delivered",
       {timeout, 30, fun held_at_the_limit_then_delivered/0}},
      {"nothing is sent while the breaker is open; a half_open single endpoint drains",
       {timeout, 30, fun open_holds_half_open_single_endpoint_drains/0}},
      {"CH-7 (UP-11): all endpoints half_open: one send at a time is the probe, and its answer moves that endpoint",
       {timeout, 60, fun multi_endpoint_half_open_sends_one_probe/0}},
      {"CH-7b (sec8-1): all endpoints half_open, every held entry sent before, endpoint 1 blackholed: its probe timeout opens it, endpoint 2 is probed and closes, the hold drains",
       {timeout, 60, fun retried_entries_do_not_starve_the_second_endpoint_probe/0}},
      {"UP-9: while half_open one send is in flight, with one endpoint too; the window is whole again once closed",
       {timeout, 60, fun half_open_has_one_in_flight/0}},
      {"CH-1 (UP-1): one dead endpoint of two opens its own breaker, the healthy one keeps delivering, the window holds",
       {timeout, 60, fun dead_endpoint_does_not_starve_the_drain/0}},
      {"one agent's frame answered with an error status, again and again, leaves the breaker closed",
       {timeout, 60, fun answered_poison_leaves_the_breaker_closed/0}},
      {"a frame that times out on every try is charged to the breaker once, not once per try",
       {timeout, 60, fun repeated_timeout_is_charged_once/0}},
      {"a real dead endpoint still opens its breaker: failures of distinct events, one send each",
       {timeout, 60, fun dead_endpoint_still_opens/0}},
      {"UP-1: with no healthy endpoint left, a timeout still halves the window",
       {timeout, 60, fun timeout_with_no_healthy_sibling_halves/0}},
      {"a closed breaker drains what an open one held",
       {timeout, 30, fun closing_drains/0}},
      {"a failed send is held again and delivered on the next attempt",
       {timeout, 30, fun retried_after_a_failure/0}},
      {"an acknowledged=false answer is held again, with no attempt limit while nothing is delivering",
       {timeout, 60, fun unacknowledged_is_retried_without_a_limit/0}},
      {"UP-3: an acknowledged=false answer that never changes ends as attempts while others deliver",
       {timeout, 60, fun unacknowledged_poison_ends_as_attempts/0}},
      {"a request fault is retired as rejected after one send",
       {timeout, 30, fun request_fault_is_rejected/0}},
      {"a local encode error is retired as rejected",
       {timeout, 30, fun local_error_is_rejected/0}},
      {"design doc 7.4 (owner ruling 2026-12-20): INVALID_ARGUMENT from many agents is lost{rejected} per report, none returned or owed, and the replay gate stays open",
       {timeout, 60, fun invalid_argument_is_lost_and_leaves_the_gate_open/0}},
      {"transport failures are held with no attempt limit, even while others deliver",
       {timeout, 60, fun transport_failures_have_no_attempt_limit/0}},
      {"CH-2a (UP-3): a frame that always times out ends as lost poison while others deliver, and the window recovers",
       {timeout, 60, fun timeout_poison_ends_as_poison/0}},
      {"UP-3: timeouts and unacknowledged answers with nothing delivering never reach the attempt limit",
       {timeout, 60, fun counted_failures_in_an_outage_have_no_limit/0}},
      {"B5: with only a registration succeeding (no forward delivered) a poison frame ends as attempts",
       {timeout, 60, fun poison_ends_as_attempts_when_a_registration_succeeds/0}},
      {"B5: with only an inventory call succeeding a poison frame ends as attempts",
       {timeout, 60, fun poison_ends_as_attempts_when_an_inventory_call_succeeds/0}},
      {"B5: with only a stream-status notification succeeding a poison frame ends as attempts",
       {timeout, 60, fun poison_ends_as_attempts_when_a_notify_succeeds/0}},
      {"B5: an upstream success older than 30 s is an outage, not health: no attempt limit",
       {timeout, 60, fun a_stale_success_is_an_outage/0}},
      {"answered errors end as attempts after 8, counted only while other forwards deliver",
       {timeout, 60, fun answered_errors_hit_the_attempt_limit_only_when_healthy/0}},
      {"answered errors with nothing delivering never reach the attempt limit",
       {timeout, 60, fun answered_errors_in_an_outage_have_no_limit/0}},
      {"B5 combined rule: a Guardian store broken for every agent while upstream calls succeed ends by TTL, not as attempts",
       {timeout, 60, fun shared_failure_is_not_a_poison_frame/0}},
      {"B5 combined rule: two poison agents among a delivering one both end as lost poison",
       {timeout, 90, fun poison_among_delivering_agents_ends_as_poison/0}},
      {"a send uses the configured upstream_rpc_timeout_ms, not the fixed default",
       {timeout, 30, fun send_uses_the_configured_rpc_timeout/0}},
      {"a kill of the upstream process leaves no Guardian worker alive, and none beyond the window",
       {timeout, 60, fun upstream_kill_leaves_no_worker/0}},
      {"a worker past the gateway deadline is killed and held again, and the sweep goes past it",
       {timeout, 60, fun hung_worker_is_killed_and_the_sweep_goes_on/0}},
      {"a payload over 128 KiB is refused at admission as too_large, never accepted; one at 128 KiB is delivered",
       {timeout, 30, fun payload_over_the_cap_is_refused_as_too_large/0}},
      {"a worker that dies without a result is held once, then lost as crashed",
       {timeout, 30, fun worker_death_then_crashed/0}},
      {"an entry older than the TTL ends as ttl at dequeue",
       {timeout, 30, fun ttl_at_dequeue/0}},
      {"an expired entry is counted lost by the sweep while the gate is shut",
       {timeout, 30, fun ttl_sweep_while_open/0}},
      {"qe-1: a burst of expired entries over several slices all expire, in one chain, and fresh admits are accepted after",
       {timeout, 60, fun ttl_sweep_burst_clears_in_slices/0}},
      {"a tick and a continue never run two sweep chains",
       {timeout, 60, fun sweep_chain_is_never_duplicated/0}},
      {"UP-2: expired entries met at dequeue are cleared in slices, and the process answers between them",
       {timeout, 60, fun dequeue_expiry_is_sliced/0}},
      {"a session killed between the held row and the wake-up: the tick's repair indexes the row and it is delivered",
       {timeout, 30, fun session_killed_before_the_wake_is_indexed_and_delivered/0}},
      {"a session killed after the wake-up: the repair indexes nothing twice and the event is delivered once",
       {timeout, 30, fun session_killed_after_the_wake_is_delivered_once/0}},
      {"COD-R3-01: another session's give-up over a no_custody row under a silent registry leaves a sessionless owed row, and the registry coming back naming that session replays it",
       {timeout, 30, fun silent_registry_over_no_custody_is_replayed_for_the_returning_session/0}},
      {"COD-R3-04: a row the repair's reindex finds is a frame admitted: the replay of its agent, near its inactivity limit, is not timed out the same tick",
       {timeout, 30, fun a_reindexed_frame_extends_the_replay_deadline/0}},
      {"COD-R3-03: a live admission racing a repair's reindex is indexed by its own wake-up, after its accepted count, and delivered once",
       {timeout, 30, fun a_live_admission_is_accepted_before_it_is_delivered_during_a_repair/0}},
      {"COD-R3-03: settle_marked/0 reports the highest sequence number of the drained repair, and scan_index/1 stops at it",
       fun repair_mark_bounds_the_scan/0},
      {"perf-3: a wake-up does the put and the drain only, never release_settled",
       fun wake_does_not_settle/0},
      {"the drain window halves on an unacknowledged answer and a timeout and regrows by one per delivery",
       {timeout, 30, fun drain_window_halves_and_regrows/0}},
      {"one send in flight per agent, in order, and a failed head is resent before the rest",
       {timeout, 30, fun per_agent_order_with_a_retry/0}},
      {"agents are served in turn", {timeout, 30, fun agents_are_served_in_turn/0}},
      {"a refusal is counted at the caller on its reason's counter (returned or lost), never evicts, and is never accepted",
       {timeout, 30, fun refusals_are_lost_not_accepted/0}},
      {"a refusal without a table is counted lost as unavailable", fun unavailable_without_a_table/0},
      {"the counters balance: accepted = delivered + held + returned + lost over the post-admission reasons",
       {timeout, 60, fun counters_balance_through_a_mixed_run/0}},
      {"the split counters balance through a mixed run: delivered, returned (ttl), lost (rejected) and a refusal (too_large)",
       {timeout, 60, fun split_counters_balance_through_a_mixed_run/0}},
      {"every give-up reason counts on its table's counter and marks the agent owed exactly when the table says",
       {timeout, 30, fun give_up_follows_the_table/0}},
      {"FLIPPED (#10803): an agent with no live session is marked owed all the same",
       {timeout, 30, fun no_session_no_owed_row/0}},
      {"#10803: a give-up names the session of its entry; another session's entry leaves the row",
       fun give_up_names_the_session_of_the_entry/0},
      {"#10803 (CH-17, old-agent mode): after a failure reply every later give-up of a reason that owes counts lost{no_custody} (after acceptance) or lost{no_custody_refused} (at admission), never returned; the first give-up, other sessions, and the reasons that never owe stay as they were",
       fun no_custody_give_ups_are_lost/0},
      {"#10803: a held entry of a no_custody agent that ends by TTL is lost{no_custody} and the balance holds",
       {timeout, 30, fun no_custody_ttl_end_balances/0}},
      {"#10803: the held entry carries its session's id and peer, and the give-up of it uses them",
       {timeout, 30, fun the_entry_carries_its_sessions_origin/0}},
      {"#11101: frames marked ack1 fill at most half the hold: a further one is returned and owed, and an unmarked report is still accepted",
       {timeout, 30, fun marked_frames_leave_room_for_agents_with_no_copy/0}},
      {"the refusal at admission marks the agent owed (agent_full, bytes_full, queue_full) but not too_large",
       {timeout, 30, fun owed_at_the_admission_site/0}},
      {"#10803 (sec-4, erl-5): the restart index rebuild reads no frame body: it never calls scan/0, and every entry is indexed again",
       {timeout, 30, fun recovery_reads_no_frame_body/0}},
      {"CH-22 (#10803): 64 agent ids at one address hold at most the peer share; the refused are returned, owed and none lost; an agent at another address is admitted; the peer is the session's, never a frame's",
       {timeout, 30, fun ch22_a_peer_share_through_the_session_origin/0}},
      {"a forward ended at dequeue marks owed for ttl and crashed, not for rejected",
       {timeout, 60, fun owed_at_the_retire_site/0}},
      {"attempts marks the agent owed",
       {timeout, 60, fun owed_after_attempts/0}},
      {"FLIPPED (#10803): a lone poison entry among delivering agents ends as returned poison and the agent is owed",
       {timeout, 60, fun lone_poison_among_delivering_ends_as_poison/0}},
      {"a quiet gateway with one poison agent and only heartbeats ends as returned attempts, owed",
       {timeout, 60, fun quiet_gateway_poison_is_owed/0}},
      {"one weak charged try after the first makes the retirement returned attempts, owed",
       {timeout, 60, fun one_weak_try_makes_it_attempts/0}},
      {"the TTL sweep marks the agent owed",
       {timeout, 30, fun owed_at_the_sweep_site/0}},
      {"the recovery of an entry in flight at two restarts marks the agent owed",
       {timeout, 30, fun owed_at_the_recovery_site/0}},
      {"K3: a kill just before the give-up of an expired entry loses nothing",
       {timeout, 30, fun() -> ttl_retire_killed_at(giveup_enter) end}},
      {"K3: a kill between the give-up and the delete of an expired entry leaves the row and the count",
       {timeout, 30, fun() -> ttl_retire_killed_at(delete_enter) end}},
      {"K3: a kill just after the delete of an expired entry leaves it counted",
       {timeout, 30, fun() -> ttl_retire_killed_at(delete_exit) end}},
      {"K3: a kill just before the give-up of an entry the restart gives up as crashed loses nothing",
       {timeout, 30, fun() -> recovery_retire_killed_at(giveup_enter) end}},
      {"K3: a kill between the give-up and the delete of a crashed entry leaves the row and the count",
       {timeout, 30, fun() -> recovery_retire_killed_at(delete_enter) end}},
      {"K3: a kill just after the delete of a crashed entry leaves it counted",
       {timeout, 30, fun() -> recovery_retire_killed_at(delete_exit) end}},
      {"FLIPPED (#10803): a delivered report does not reset the agent's rounds",
       {timeout, 30, fun a_delivery_does_not_reset_the_owed_rounds/0}},
      {"the tick sweeps idle replayed rows every 30 s and reports the owed gauges",
       {timeout, 30, fun the_tick_sweeps_owed_rows_and_reports_the_gauges/0}},
      {"#10803: a replay goes only while the process runs, the breaker is closed, an upstream call succeeded in the last 30 s and no agent has a failing head; a hold goes meanwhile",
       {timeout, 60, fun the_replay_gate/0}},
      {"qe2-1 (hp-2): the gate and the attempt rule read the LATER of this process's last success and the heartbeat buffer's stamp: either one fresh is healthy, both stale or absent is not",
       {timeout, 60, fun the_last_ok_is_the_later_of_the_two_stamps/0}},
      {"#10803 (sre-1): every tick reports why the replay gate is shut, from the same reading that decides it: open, stopping, breaker, no_recent_success, shared_failure, no_table, in that precedence",
       {timeout, 60, fun the_gate_reason_is_reported_from_the_same_reading/0}},
      {"#10803 (qe-1): the gate hands the signal tick the hold's real held count, byte total and limits: a replay goes at exactly half the entry cap and half the byte budget minus one tail, never past it",
       {timeout, 60, fun the_gate_reads_the_holds_counts_and_limits/0}},
      {"#10803 (qe-3): an error, an exit or a throw in the signal tick leaves the upstream process alive, warns once, keeps its signal memory and the next tick signals",
       {timeout, 60, fun a_fault_in_the_signal_tick_leaves_the_process_alive/0}},
      {"#10803, S5: a restarted upstream process still replays the owed agents and asks a silent replayed one again",
       {timeout, 60, fun replays_survive_an_upstream_restart/0}},
      {"#10803: a frame admitted after the replay is the agent's answer, one admitted before it is not",
       {timeout, 60, fun a_wake_after_the_replay_answers_it/0}},
      {"a Guardian result feeds its endpoint's breaker; an unacknowledged answer does not; a single half_open endpoint is not decided by one",
       {timeout, 30, fun guardian_results_feed_the_breaker/0}},
      {"the wake-up carries no frame and the held frames are not in the state",
       fun held_frames_are_never_in_the_mailbox_or_the_state/0},
      {"killing the upstream process with entries held and in flight loses none",
       {timeout, 60, fun upstream_kill_and_restart_loses_none/0}},
      {"an entry in flight at two restarts is given up as crashed",
       {timeout, 30, fun recovered_in_flight_twice_is_crashed/0}},
      {"a wake-up for an entry the recovery already indexed changes nothing",
       {timeout, 30, fun wake_after_recovery_is_a_duplicate/0}},
      {"terminate does not count the held entries lost and the table keeps them",
       {timeout, 30, fun terminate_keeps_the_table/0}},
      {"guardian_forward_max_inflight can only lower the limit",
       {timeout, 30, fun max_inflight_only_lowers/0}},
      {"CH-5: one agent of large frames is refused by its byte share, the others are accepted",
       {timeout, 30, fun byte_hog_is_refused_others_accepted/0}},
      {"qe-2: the real encoder refuses a request over 4 MiB and accepts one at the bound",
       {timeout, 30, fun encode_request_size_bound/0}},
      {"qe-2: an oversized frame through the real encode path is lost as rejected on attempt 1",
       {timeout, 30, fun oversized_frame_is_rejected_through_the_real_encoder/0}},
      {"a result that reached the mailbox behind the deadline timer is used, not counted as a timeout",
       {timeout, 30, fun late_result_beats_the_deadline/0}},
      {"CH-12 (a) (#10803, ruling: never drop on inference): a shard whose forwards time out, while others deliver, ends returned and owed, never lost, and its reports reach the server by replay",
       {timeout, 120, fun ch12_a_timeouts_on_a_shard/0}},
      {"CH-12 (b): the same for an answered INTERNAL",
       {timeout, 120, fun ch12_b_internal_on_a_shard/0}},
      {"CH-12 (c): the same for acknowledged=false",
       {timeout, 120, fun ch12_c_unacknowledged_on_a_shard/0}},
      {"CH-12 (d): one lone failing agent among delivering ones is returned and owed, not lost",
       {timeout, 120, fun ch12_d_a_lone_failing_agent/0}},
      {"CH-13 (a): one failing agent does not close the replay gate for the node",
       {timeout, 120, fun ch13_a_one_failing_head/0}},
      {"CH-13 (b) (hp-2): a heartbeat success alone opens the gate; a failed flush does not",
       {timeout, 120, fun ch13_b_a_heartbeat_opens_the_gate/0}},
      {"CH-13 (c): a shared failure lets one probe replay in; when the heads clear the gate opens within a tick",
       {timeout, 120, fun ch13_c_a_shared_failure_closes_and_reopens/0}},
      {"CH-13 (d): an agent that keeps sending failing reports does not hold the others' replays back",
       {timeout, 120, fun ch13_d_a_repeating_failing_agent/0}},
      {"CH-13 (e) (hp-3): a half_open single endpoint that delivers Guardian forwards opens the gate; without a Guardian delivery it stays shut",
       {timeout, 120, fun ch13_e_a_half_open_breaker/0}},
      {"CH-13 (f): two failing agents on a quiet node, 300 owed: the probe's own delivery opens the gate",
       {timeout, 120, fun ch13_f_the_probe_opens_the_gate/0}},
      {"CH-21 (#10803): the classifier output for every gRPC status 0 to 16; only INVALID_ARGUMENT and a local encode error retire a report",
       fun classification_of_every_status/0},
      {"#10803: a server that answers NOT_FOUND on the call loses nothing",
       {timeout, 30, fun a_server_mistake_on_the_contract_returns_the_report/0}},
      {"reserved_streams stays 61", fun reserved_streams_is_61/0},
      {"the classification of every result shape", fun classification/0}
     ]}.

%%%===================================================================
%%% Fixture
%%%===================================================================

setup() ->
    {ok, _} = application:ensure_all_started(telemetry),
    catch meck:unload(yuzu_grpc_client),
    [application:unset_env(yuzu_gw, K) || K <- ?KEYS],
    application:set_env(yuzu_gw, circuit_breaker_failure_threshold, 3),
    %% No idle probe: a half_open breaker is moved only by what a test sends.
    application:set_env(yuzu_gw, upstream_idle_probe, false),
    %% A timer never moves the breaker in these tests: a test sends circuit_half_open.
    application:set_env(yuzu_gw, circuit_breaker_reset_timeout_ms, 600000),
    application:set_env(yuzu_gw, circuit_breaker_max_reset_timeout_ms, 600000),
    new_tables(),
    ok = persistent_term:put({?MODULE, behavior}, fun(_N, _A, _F) -> acked() end),
    ok = persistent_term:put({?MODULE, other}, fun() -> {ok, #{}, #{}} end),
    meck:new(yuzu_grpc_client, [non_strict, no_link]),
    meck:expect(yuzu_grpc_client, unary, fun ?MODULE:mock_unary/5),
    Owner = start_owner(),
    Id = {?MODULE, erlang:unique_integer([positive])},
    ok = telemetry:attach_many(Id, [[yuzu, gw, guardian, E] || E <- ?EVENTS],
                               fun ?MODULE:handle_telemetry/4, undefined),
    Pid = start_upstream(),
    #{owner => Owner, handler => Id, upstream => Pid}.

cleanup(#{owner := Owner, handler := Id}) ->
    telemetry:detach(Id),
    release_blocked(),
    stop_upstream(),
    catch meck:unload(yuzu_grpc_client),
    Owner ! stop,
    ok = wait_until(fun() -> not is_process_alive(Owner) end),
    yuzu_gw_guardian_store:delete_table(),
    [application:unset_env(yuzu_gw, K) || K <- ?KEYS],
    catch ets:delete(?CALLS),
    catch ets:delete(?CNT),
    persistent_term:erase({?MODULE, behavior}),
    persistent_term:erase({?MODULE, other}),
    persistent_term:erase({?MODULE, encode}),
    persistent_term:erase({?MODULE, ep_behavior}),
    ok.

new_tables() ->
    catch ets:delete(?CALLS),
    catch ets:delete(?CNT),
    ?CALLS = ets:new(?CALLS, [named_table, public, ordered_set]),
    ?CNT = ets:new(?CNT, [named_table, public, set]),
    ets:insert(?CNT, {calls, 0}),
    ok.

%% The process that owns the hold table, as the supervisor does: it outlives the
%% upstream process.
start_owner() ->
    Test = self(),
    Owner = spawn(fun() ->
        yuzu_gw_guardian_store:delete_table(),
        ok = yuzu_gw_guardian_store:ensure_table(),
        Test ! {owner_ready, self()},
        receive stop -> ok end
    end),
    receive {owner_ready, Owner} -> Owner after 5000 -> erlang:error(owner_not_ready) end.

start_upstream() ->
    case whereis(yuzu_gw_upstream) of
        undefined -> ok;
        Old -> catch unlink(Old), catch gen_server:stop(Old, shutdown, 1000)
    end,
    {ok, Pid} = yuzu_gw_upstream:start_link(),
    unlink(Pid),
    Pid.

stop_upstream() ->
    case whereis(yuzu_gw_upstream) of
        undefined -> ok;
        Pid -> catch gen_server:stop(Pid, shutdown, 5000)
    end.

restart_upstream(Env) ->
    stop_upstream(),
    [application:set_env(yuzu_gw, K, V) || {K, V} <- Env],
    start_upstream().

%% The mocked client. A Guardian forward goes to the test's behaviour fun (called in
%% the worker); every other RPC (a proxied registration) to the "other" fun.
mock_unary(_Metadata, Path, Request, Def, Opts) ->
    case binary:match(Path, <<"ForwardGuardianMessage">>) of
        nomatch ->
            (persistent_term:get({?MODULE, other}))();
        _ ->
            #{agent_id := Agent, response := Frame} = Request,
            N = ets:update_counter(?CNT, calls, 1),
            true = ets:insert(?CNT, {last_timeout, maps:get(timeout, Opts)}),
            true = ets:insert(?CALLS, {N, Agent, Frame}),
            %% A test that sets `encode' runs the request through the REAL marshal fun
            %% (the one do_rpc_planned gives the client), as grpcbox does before sending.
            case persistent_term:get({?MODULE, encode}, false) of
                true  -> _ = (maps:get(marshal, Def))(Request), ok;
                false -> ok
            end,
            case persistent_term:get({?MODULE, ep_behavior}, undefined) of
                undefined ->
                    (persistent_term:get({?MODULE, behavior}))(N, Agent, Frame);
                EpFun ->
                    E = pick_endpoint(Opts),
                    {endpoint, E, EpFun(E, N, Agent, Frame)}
            end
    end.

%% What the client does: one of the two endpoints the call does not avoid, in turn.
pick_endpoint(Opts) ->
    Avoid = maps:get(avoid, Opts, []),
    case [E || E <- [1, 2], not lists:member(E, Avoid)] of
        []         -> 1;
        Candidates ->
            I = ets:update_counter(?CNT, rr, 1, {rr, 0}),
            lists:nth((I rem length(Candidates)) + 1, Candidates)
    end.

handle_telemetry([yuzu, gw, guardian, forward_held], M, _Meta, _) ->
    ets:insert(?CNT, {held_gauges, M});
handle_telemetry([yuzu, gw, guardian, Name], #{count := N}, Meta, _) ->
    Key = case maps:find(reason, Meta) of
              {ok, R} -> {Name, R};
              error   -> {Name}
          end,
    _ = ets:update_counter(?CNT, Key, N, {Key, 0}),
    ok.

%%%===================================================================
%%% Helpers
%%%===================================================================

acked() -> {ok, #{acknowledged => true}, #{}}.

behave(Fun) -> persistent_term:put({?MODULE, behavior}, Fun).
%% fun(Endpoint, CallNo, AgentId, Frame) -> raw result; the mock adds the endpoint.
ep_behave(Fun) -> persistent_term:put({?MODULE, ep_behavior}, Fun).

%% Every proxied and Guardian call from here on is made on a channel of two endpoints.
two_endpoints() ->
    application:set_env(yuzu_gw, upstream_client,
                        #{channels => [{default_channel, [{http, "s1.example", 50051, []},
                                                          {http, "s2.example", 50051, []}],
                                        #{pool_size => 1}}]}),
    _ = restart_upstream([]),
    ok.

%% The breakers are never opened by the failures a test makes on purpose.
high_threshold() ->
    _ = restart_upstream([{circuit_breaker_failure_threshold, 1000}]),
    ok.

%% The published breaker of endpoint E (the cell the call paths read).
ep_state(E) ->
    Cell = persistent_term:get({yuzu_gw_upstream, ep_cell}),
    case atomics:get(Cell, 2 + (E - 1) * 3) of
        0 -> closed;
        1 -> open;
        2 -> half_open
    end.

ep_snap() ->
    Cell = persistent_term:get({yuzu_gw_upstream, ep_cell}),
    maps:from_list([{E, atomics:get(Cell, 3 + (E - 1) * 3)} || E <- [1, 2]]).

%% N failed calls charged to endpoint E, as a worker's result is.
fail_endpoint(E, N) ->
    Info = #{ep => E, targets => [E], snap => ep_snap(), probe => undefined},
    [gen_server:cast(yuzu_gw_upstream,
                     {rpc_result, 0, {error, {internal, <<"timeout">>}}, Info})
     || _ <- lists:seq(1, N)],
    barrier().

timeout_answer() -> {error, {<<"4">>, <<"deadline">>}, #{}}.
other(Fun) -> persistent_term:put({?MODULE, other}, Fun).

%% Counters: c(Name) is the sum over every reason; c(Name, Reason) one reason.
c(Name) ->
    lists:sum([N || {{Nm}, N} <- ets:tab2list(?CNT), Nm =:= Name]) +
        lists:sum([N || {{Nm, _R}, N} <- ets:tab2list(?CNT), Nm =:= Name]).
c(Name, Reason) ->
    case ets:lookup(?CNT, {Name, Reason}) of [{_, N}] -> N; [] -> 0 end.

%% Every give-up so far, on either counter and for every reason.
given_up() -> c(forward_returned) + c(forward_lost).

calls() -> ets:lookup_element(?CNT, calls, 2).
calls_of(Agent) -> [F || {_, A, F} <- ets:tab2list(?CALLS), A =:= Agent].
call_log() -> [{A, F} || {_, A, F} <- ets:tab2list(?CALLS)].

held() -> maps:get(count, yuzu_gw_guardian_store:counts()).

frame(N) -> #{plugin => <<"__guard__">>, action => <<"event">>, payload => <<N:32>>}.
agent(N) -> <<"agent-", (integer_to_binary(N))/binary>>.

fwd(Agent, N) -> ok = yuzu_gw_upstream:forward_guardian_message(Agent, frame(N)).

%% A synchronous call flushes the upstream's mailbox: every cast sent before it, and
%% every result already in the mailbox, has been handled when it returns.
barrier() -> _ = yuzu_gw_upstream:circuit_state(), ok.

wait_until(Pred) -> wait_until(Pred, 10000).
wait_until(Pred, Left) when Left =< 0 -> case Pred() of true -> ok; false -> {error, timeout} end;
wait_until(Pred, Left) ->
    case Pred() of
        true  -> ok;
        false -> timer:sleep(5), wait_until(Pred, Left - 5)
    end.

await(Pred) -> ?assertEqual(ok, wait_until(Pred)).

%% accepted = delivered + held + every give-up whose reason follows admission, on either
%% counter (the give-up table says which reasons those are). Read with the upstream
%% process suspended, so no handler is half done.
balance() ->
    ok = sys:suspend(yuzu_gw_upstream),
    try
        GivenUp = lists:sum([c(forward_returned, R) + c(forward_lost, R)
                             || R <- yuzu_gw_guardian:after_acceptance_reasons()]),
        {c(forward_accepted), c(forward_delivered) + GivenUp + held()}
    after
        ok = sys:resume(yuzu_gw_upstream)
    end.

assert_balanced() ->
    {Accepted, Accounted} = balance(),
    ?assertEqual(Accepted, Accounted).

%% Trip the single-endpoint breaker open with failing registrations.
trip_open() ->
    other(fun() -> {error, connection_refused} end),
    [_ = yuzu_gw_upstream:proxy_register(#{info => #{}}) || _ <- lists:seq(1, 3)],
    ?assertEqual(open, yuzu_gw_upstream:circuit_state()).

half_open() ->
    yuzu_gw_upstream ! circuit_half_open,
    ?assertEqual(half_open, yuzu_gw_upstream:circuit_state()).

%% Workers that block until released: each reports itself to the test.
block_workers() ->
    Test = self(),
    behave(fun(_N, A, _F) ->
               Test ! {entered, self(), A},
               receive {go, Result} -> Result end
           end).

entered() -> receive {entered, W, A} -> {W, A} after 5000 -> erlang:error(no_worker_entered) end.
release(W, Result) -> W ! {go, Result}.

release_blocked() ->
    receive {entered, W, _} -> W ! {go, acked()}, release_blocked() after 0 -> ok end.

up_get(Field) ->
    element(up_index(Field), sys:get_state(yuzu_gw_upstream)).

up_set(Field, Value) ->
    _ = sys:replace_state(yuzu_gw_upstream, fun(St) -> setelement(up_index(Field), St, Value) end),
    ok.

up_index(Field) ->
    Fields = up_fields(),
    case [I || {I, F} <- lists:zip(lists:seq(2, length(Fields) + 1), Fields), F =:= Field] of
        [I] -> I;
        []  -> erlang:error({no_such_state_field, Field, Fields})
    end.

up_fields() ->
    case persistent_term:get({?MODULE, up_fields}, undefined) of
        undefined ->
            Src = filename:join([code:lib_dir(yuzu_gw), "src", "yuzu_gw_upstream.erl"]),
            {ok, Forms} = epp:parse_file(Src, []),
            [Fs] = [Fs0 || {attribute, _, record, {state, Fs0}} <- Forms],
            Names = [field_name(F) || F <- Fs],
            persistent_term:put({?MODULE, up_fields}, Names),
            Names;
        Names ->
            Names
    end.

field_name({typed_record_field, F, _Type}) -> field_name(F);
field_name({record_field, _, {atom, _, Name}}) -> Name;
field_name({record_field, _, {atom, _, Name}, _Default}) -> Name.

%% Skip the backoff: index every held entry that is not in flight afresh (as a
%% recovery does) so it is ready at once, then settle. The answered-error counts and
%% every counter are untouched.
expedite() -> expedite(0).

%% As expedite/0, with every entry indexed as one that was sent Tried times before.
expedite(Tried) ->
    await(fun() -> map_size(up_get(guardian_pids)) =:= 0 end),
    Now = erlang:monotonic_time(millisecond),
    Entries = [E || E = #{in_flight := false} <- yuzu_gw_guardian_store:scan()],
    InFlight = [S || #{seq := S, in_flight := true} <- yuzu_gw_guardian_store:scan()],
    Q = lists:foldl(fun(#{seq := Seq, agent := A}, Acc) ->
                        case lists:member(Seq, InFlight) of
                            true  -> Acc;
                            false -> element(2, yuzu_gw_guardian_queue:put(A, Seq, Tried, Now, Acc))
                        end
                    end, yuzu_gw_guardian_queue:new(), Entries),
    up_set(gq, Q),
    case Entries of
        [#{seq := S0, agent := A0} | _] -> gen_server:cast(yuzu_gw_upstream, {guardian_wake, S0, A0});
        [] -> ok
    end,
    barrier().

%%%===================================================================
%%% Tests
%%%===================================================================

delivered_once() ->
    fwd(<<"agent-1">>, 1),
    await(fun() -> c(forward_delivered) =:= 1 end),
    ?assertEqual(1, c(forward_accepted)),
    ?assertEqual([{<<"agent-1">>, frame(1)}], call_log()),
    await(fun() -> held() =:= 0 end),
    ?assertEqual(0, given_up()),
    ?assertEqual(0, c(forward_dropped)),
    assert_balanced().

ok_without_a_field() ->
    behave(fun(_, _, _) -> {ok, #{}, #{}} end),
    fwd(agent(1), 1),
    await(fun() -> c(forward_delivered) =:= 1 end).

held_at_the_limit_then_delivered() ->
    block_workers(),
    Agents = [agent(I) || I <- lists:seq(1, ?MAX_INFLIGHT + 1)],
    [fwd(A, I) || {I, A} <- lists:zip(lists:seq(1, ?MAX_INFLIGHT + 1), Agents)],
    Workers = [entered() || _ <- lists:seq(1, ?MAX_INFLIGHT)],
    barrier(),
    %% the 51st is held: nothing is dropped, the in-flight count is the limit
    ?assertEqual(?MAX_INFLIGHT + 1, c(forward_accepted)),
    ?assertEqual(?MAX_INFLIGHT, calls()),
    ?assertEqual(0, given_up()),
    ?assertEqual(0, c(forward_dropped)),
    ?assertEqual(?MAX_INFLIGHT + 1, held()),
    ?assertEqual(?MAX_INFLIGHT, map_size(up_get(guardian_pids))),
    %% finish one worker: the held one goes out
    {W1, _} = hd(Workers),
    release(W1, acked()),
    {W51, A51} = entered(),
    ?assert(lists:member(A51, Agents)),
    [release(W, acked()) || {W, _} <- tl(Workers)],
    release(W51, acked()),
    await(fun() -> c(forward_delivered) =:= ?MAX_INFLIGHT + 1 end),
    await(fun() -> held() =:= 0 end),
    assert_balanced().

open_holds_half_open_single_endpoint_drains() ->
    trip_open(),
    [fwd(agent(I), I) || I <- lists:seq(1, 5)],
    barrier(),
    ?assertEqual(5, c(forward_accepted)),
    ?assertEqual(0, calls()),
    ?assertEqual(5, held()),
    ?assertEqual(0, given_up()),
    %% half_open with one endpoint: every call passes, so the hold drains, and the
    %% breaker is exactly where it was.
    half_open(),
    await(fun() -> c(forward_delivered) =:= 5 end),
    ?assertEqual(half_open, yuzu_gw_upstream:circuit_state()),
    assert_balanced().

%% CH-7 (UP-11): two endpoints, both half_open, upstream_idle_probe=false (the fixture):
%% nothing else probes, so the hold must. ONE entry is sent, to the first half_open
%% endpoint, holding that endpoint's token; the others stay held. A probe that fails
%% reopens ITS endpoint (the aggregate stays half_open and the next probe goes to the
%% other endpoint); one that succeeds closes its endpoint and the hold drains.
multi_endpoint_half_open_sends_one_probe() ->
    two_endpoints(),
    Test = self(),
    ep_behave(fun(E, _N, A, _F) ->
                  Test ! {entered, self(), E, A},
                  receive {go, Result} -> Result end
              end),
    fail_endpoint(1, 3),
    fail_endpoint(2, 3),
    ?assertEqual([open, open], [ep_state(1), ep_state(2)]),
    ?assertEqual(open, yuzu_gw_upstream:circuit_state()),
    [fwd(agent(I), I) || I <- lists:seq(1, 4)],
    barrier(),
    ?assertEqual(0, calls()),
    yuzu_gw_upstream ! {circuit_half_open, 1},
    yuzu_gw_upstream ! {circuit_half_open, 2},
    ?assertEqual(half_open, yuzu_gw_upstream:circuit_state()),
    ?assertEqual([half_open, half_open], [ep_state(1), ep_state(2)]),
    %% exactly one send, to endpoint 1, and no second one beside it
    {W1, 1, _} = entered_ep(),
    barrier(),
    [fwd(agent(I), I) || I <- [5, 6]],
    barrier(),
    ?assertEqual(1, calls()),
    ?assertEqual(1, map_size(up_get(guardian_pids))),
    %% it fails: endpoint 1 reopens, endpoint 2 is probed next (once the entry is due)
    W1 ! {go, timeout_answer()},
    await(fun() -> ep_state(1) =:= open end),
    ?assertEqual(half_open, yuzu_gw_upstream:circuit_state()),
    {W2, 2, _} = entered_ep(),
    barrier(),
    ?assertEqual(2, calls()),
    ?assertEqual(1, map_size(up_get(guardian_pids))),
    %% it succeeds: endpoint 2 closes, the aggregate with it, and the hold drains
    W2 ! {go, acked()},
    await(fun() -> ep_state(2) =:= closed end),
    ?assertEqual(closed, yuzu_gw_upstream:circuit_state()),
    ep_behave(fun(_E, _N, _A, _F) -> acked() end),
    release_blocked_ep(),
    await(fun() -> expedite(), held() =:= 0 end),
    ?assertEqual(0, given_up()),
    assert_balanced().

%% CH-7b (sec8-1): as CH-7, but every held entry was sent before (Tried 1, as the
%% entries whose timeouts opened the breakers are) and endpoint 1 is a blackhole (every
%% send to it times out). A probe's result must always decide its endpoint: endpoint
%% 1's first probe timeout is charged although the entry was sent before, so it
%% reopens, its token is free but it is no longer a candidate, and endpoint 2 is
%% probed, answers, and closes. Uncharged, endpoint 1 stays half_open and is probed
%% again with every next entry for ever, and endpoint 2 never is.
retried_entries_do_not_starve_the_second_endpoint_probe() ->
    two_endpoints(),
    ep_behave(fun(1, _N, _A, _F) ->
                  ets:update_counter(?CNT, e1_calls, 1, {e1_calls, 0}),
                  timeout_answer();
                 (2, _N, _A, _F) ->
                  ets:update_counter(?CNT, e2_calls, 1, {e2_calls, 0}),
                  acked()
              end),
    fail_endpoint(1, 3),
    fail_endpoint(2, 3),
    ?assertEqual([open, open], [ep_state(1), ep_state(2)]),
    [fwd(agent(I), I) || I <- lists:seq(1, 4)],
    barrier(),
    ?assertEqual(0, calls()),
    expedite(1),
    yuzu_gw_upstream ! {circuit_half_open, 1},
    yuzu_gw_upstream ! {circuit_half_open, 2},
    ?assertEqual(half_open, yuzu_gw_upstream:circuit_state()),
    await(fun() -> ep_state(2) =:= closed end),
    ?assertEqual(open, ep_state(1)),
    ?assertEqual(closed, yuzu_gw_upstream:circuit_state()),
    %% the blackholed endpoint was probed once, and no send went to it after it reopened
    [{e1_calls, 1}] = ets:lookup(?CNT, e1_calls),
    await(fun() -> expedite(), held() =:= 0 end),
    ?assertEqual(ok, wait_until(fun() -> c(forward_delivered) =:= 4 end, 10000)),
    [{e1_calls, 1}] = ets:lookup(?CNT, e1_calls),
    ?assertEqual(0, given_up()),
    assert_balanced().

entered_ep() ->
    receive {entered, W, E, A} -> {W, E, A} after 5000 -> erlang:error(no_worker_entered) end.

release_blocked_ep() ->
    receive {entered, W, _, _} -> W ! {go, acked()}, release_blocked_ep() after 0 -> ok end.

%% UP-9: half_open caps the Guardian sends in flight at one, with one endpoint (where
%% every call passes and the send decides nothing) as with several. Closed again, the
%% window is whole.
half_open_has_one_in_flight() ->
    trip_open(),
    [fwd(agent(I), I) || I <- lists:seq(1, 6)],
    barrier(),
    block_workers(),
    half_open(),
    [begin
         {W, _} = entered(),
         barrier(),
         ?assertEqual(1, map_size(up_get(guardian_pids))),
         release(W, acked())
     end || _ <- lists:seq(1, 4)],
    ?assertEqual(half_open, yuzu_gw_upstream:circuit_state()),
    %% closed by a live call: the window is whole again, so the rest go out together
    other(fun() -> {ok, #{}, #{}} end),
    _ = yuzu_gw_upstream:proxy_register(#{info => #{}}),
    ?assertEqual(closed, yuzu_gw_upstream:circuit_state()),
    {Wa, _} = entered(),
    {Wb, _} = entered(),
    barrier(),
    ?assertEqual(2, map_size(up_get(guardian_pids))),
    release(Wa, acked()),
    release(Wb, acked()),
    await(fun() -> held() =:= 0 end),
    assert_balanced().

%% CH-1 (UP-1): two endpoints, B (2) never answers in time, A (1) acknowledges. A
%% Guardian send is charged to the endpoint it went to, so B's breaker opens after the
%% threshold and no send goes there after that; A keeps delivering while B's timeouts
%% are still out, and the drain window, which B's timeouts must not cut while A is
%% healthy, is never below its limit.
dead_endpoint_does_not_starve_the_drain() ->
    two_endpoints(),
    ep_behave(fun(2, _N, _A, _F) ->
                  ets:update_counter(?CNT, b_calls, 1, {b_calls, 0}),
                  timer:sleep(300),
                  ets:insert(?CNT, {{b_saw, erlang:unique_integer()}, c(forward_delivered)}),
                  timeout_answer();
                 (1, N, _A, _F) ->
                  N rem 7 =:= 0 andalso
                      ets:insert(?CNT, {{win_seen, N}, up_get(gwin)}),
                  acked()
              end),
    Total = 200,
    [fwd(agent(I), I) || I <- lists:seq(1, Total)],
    ?assertEqual(ok, wait_until(fun() -> c(forward_delivered) =:= Total end, 30000)),
    await(fun() -> held() =:= 0 end),
    ?assertEqual(0, given_up()),
    ?assertEqual([closed, open], [ep_state(1), ep_state(2)]),
    ?assertEqual(closed, yuzu_gw_upstream:circuit_state()),
    %% no send went to B once it had opened: only the sends of the first window
    [{b_calls, BCalls}] = ets:lookup(?CNT, b_calls),
    ?assertEqual(ok, case BCalls =< ?MAX_INFLIGHT + 6 of
                         true  -> ok;
                         false -> {too_many_sends_to_the_dead_endpoint, BCalls}
                     end),
    %% A delivered while B's timeouts were still out
    Saw = [D || {{b_saw, _}, D} <- ets:tab2list(?CNT)],
    ?assert(lists:any(fun(D) -> D >= 1 end, Saw)),
    %% the window was never cut
    Wins = [W || {{win_seen, _}, W} <- ets:tab2list(?CNT)],
    ?assertNotEqual([], Wins),
    ?assertEqual([?MAX_INFLIGHT], lists:usort(Wins)),
    ?assertEqual(?MAX_INFLIGHT, up_get(gwin)),
    assert_balanced().

%% A frame is agent content: whatever status the server answers it with, repeated, no
%% heartbeat or other call to reset the count, the endpoint answered and stays closed.
answered_poison_leaves_the_breaker_closed() ->
    behave(fun(_N, A, _F) ->
               case A of
                   <<"agent-1">> -> {error, {<<"13">>, <<"internal">>}, #{}};
                   <<"agent-2">> -> {error, {<<"14">>, <<"unavailable">>}, #{}};
                   <<"agent-3">> -> {error, {<<"8">>, <<"exhausted">>}, #{}};
                   <<"agent-4">> -> {error, {<<"2">>, <<"unknown">>}, #{}}
               end
           end),
    [fwd(agent(I), I) || I <- lists:seq(1, 4)],
    %% five rounds of four answered errors each: twenty, past the threshold of 3
    [begin
         await(fun() -> calls() >= 4 * K end),
         expedite()
     end || K <- lists:seq(1, 5)],
    ?assertEqual(closed, yuzu_gw_upstream:circuit_state()),
    ?assertEqual(0, c(forward_delivered)),
    ?assertEqual(4, held()).

%% A frame that times out on every try, on a healthy endpoint with nothing else
%% succeeding: its first send is charged, its retries are not, so it cannot reach the
%% threshold (3 here). Real backoff between tries.
repeated_timeout_is_charged_once() ->
    %% The backoff is the real one (the entry must keep its Tried count, which
    %% expedite/0 resets), at the bottom of its jitter band (a draw of 0.0): 0.25, 0.5,
    %% 1 and 2 s, not up to twice that. Only the index's random source is replaced.
    up_set(gq, yuzu_gw_guardian_queue:new(#{rand => fun() -> 0.0 end})),
    behave(fun(_, _, _) -> timeout_answer() end),
    fwd(agent(1), 1),
    await(fun() -> c(forward_retried, timeout) >= 5 end),
    ?assertEqual(closed, yuzu_gw_upstream:circuit_state()).

%% The same failures spread over distinct events (one send each, as a dead endpoint
%% gives) are charged and open the breaker, by timeout and by lost connection.
dead_endpoint_still_opens() ->
    behave(fun(_, _, _) -> timeout_answer() end),
    [fwd(agent(I), I) || I <- lists:seq(1, 3)],
    await(fun() -> yuzu_gw_upstream:circuit_state() =:= open end),
    ?assertEqual(3, c(forward_retried, timeout)),
    ?assertEqual(open, yuzu_gw_upstream:circuit_state()).

%% The window is cut for a timeout only when it says something about the server as a
%% whole: with the sibling endpoint not closed (here open) a timeout halves it.
timeout_with_no_healthy_sibling_halves() ->
    two_endpoints(),
    fail_endpoint(1, 3),
    ?assertEqual([open, closed], [ep_state(1), ep_state(2)]),
    ep_behave(fun(_E, _N, _A, _F) -> timeout_answer() end),
    %% endpoint 2 is the only one the send may use, and it is the only closed one
    fwd(agent(1), 1),
    await(fun() -> c(forward_retried, timeout) >= 1 end),
    ?assertEqual(25, up_get(gwin)).

closing_drains() ->
    trip_open(),
    [fwd(agent(I), I) || I <- lists:seq(1, 4)],
    barrier(),
    ?assertEqual(0, calls()),
    %% the breaker closes by a successful live call after half_open; with a single
    %% endpoint the hold has been draining since half_open, and stays correct
    other(fun() -> {ok, #{}, #{}} end),
    half_open(),
    _ = yuzu_gw_upstream:proxy_register(#{info => #{}}),
    ?assertEqual(closed, yuzu_gw_upstream:circuit_state()),
    await(fun() -> c(forward_delivered) =:= 4 end),
    assert_balanced().

retried_after_a_failure() ->
    Seq = sequence([{error, connection_refused}, acked()]),
    behave(Seq),
    fwd(agent(1), 1),
    await(fun() -> c(forward_retried, transport) =:= 1 end),
    ?assertEqual(1, held()),
    ?assertEqual(0, c(forward_delivered)),
    await(fun() -> c(forward_delivered) =:= 1 end),
    ?assertEqual(2, calls()),
    ?assertEqual([frame(1), frame(1)], calls_of(agent(1))),
    ?assertEqual(0, given_up()),
    await(fun() -> held() =:= 0 end),
    assert_balanced().

%% A behaviour that answers from a list, then keeps answering with the last element.
sequence(Results) ->
    Ref = atomics:new(1, []),
    fun(_N, _A, _F) ->
        I = atomics:add_get(Ref, 1, 1),
        Raw = lists:nth(min(I, length(Results)), Results),
        raw(Raw)
    end.

%% A short form for what the mock returns: an error reason or a full unary result.
raw({error, Reason}) when is_atom(Reason) -> {error, Reason};
raw(Other) -> Other.

unacknowledged_is_retried_without_a_limit() ->
    Ack = {ok, #{acknowledged => false}, #{}},
    behave(fun(_, _, _) -> Ack end),
    fwd(agent(1), 1),
    [begin
         await(fun() -> c(forward_retried, unacknowledged) >= I end),
         expedite()
     end || I <- lists:seq(1, ?ANSWERED_LIMIT + 4)],
    ?assertEqual(0, given_up()),
    ?assertEqual(1, held()),
    behave(fun(_, _, _) -> acked() end),
    expedite(),
    await(fun() -> c(forward_delivered) =:= 1 end),
    assert_balanced().

%% UP-3: an acknowledged=false answer that never changes counts toward the attempt limit
%% while others deliver, so it ends instead of holding its agent's queue to the TTL.
unacknowledged_poison_ends_as_attempts() ->
    fwd(agent(0), 0),
    await(fun() -> c(forward_delivered) =:= 1 end),
    behave(fun(_N, A, _F) ->
               case A of
                   <<"agent-poison">> -> {ok, #{acknowledged => false}, #{}};
                   _ -> acked()
               end
           end),
    fwd(<<"agent-poison">>, 99),
    [begin
         await(fun() -> c(forward_retried, unacknowledged) >= I end),
         expedite()
     end || I <- lists:seq(1, ?ANSWERED_LIMIT - 1)],
    ?assertEqual(0, c(forward_returned, attempts)),
    await(fun() -> c(forward_returned, attempts) =:= 1 end),
    ?assertEqual(?ANSWERED_LIMIT, length(calls_of(<<"agent-poison">>))),
    await(fun() -> held() =:= 0 end),
    assert_balanced().

request_fault_is_rejected() ->
    behave(fun(_, _, _) -> {error, {<<"3">>, <<"bad request">>}, #{}} end),
    fwd(agent(1), 1),
    await(fun() -> c(forward_lost, rejected) =:= 1 end),
    await(fun() -> held() =:= 0 end),
    barrier(),
    ?assertEqual(1, calls()),
    ?assertEqual(0, c(forward_retried)),
    assert_balanced().

%%--------------------------------------------------------------------
%% INVALID_ARGUMENT ends its own report (design doc 7.4, rule 2; owner ruling 2026-12-20)
%%--------------------------------------------------------------------

%% The gateway holds no memory of rejections and reads no run of them as a server fault: mass
%% rejection is not defended here (design doc 7.4, "PR 3 gate"). Six distinct agents, more than any
%% count a rule could have used, each answered INVALID_ARGUMENT: every report is lost{rejected},
%% none is returned or owed, the books balance, and the replay gate stays open: two owed agents
%% both get a replay in one tick (a probe gate would send one), and the reason is `open'.
invalid_argument_is_lost_and_leaves_the_gate_open() ->
    Test = self(),
    Id = {?MODULE, rejected_gate, erlang:unique_integer([positive])},
    ok = telemetry:attach(Id, [yuzu, gw, guardian, replay_gate], fun ?MODULE:handle_gate_reason/4, Test),
    try
        Agents = [agent(I) || I <- lists:seq(1, 8)],
        with_spy_sessions(Agents, fun() ->
            behave(fun(_, _, _) -> {error, {<<"3">>, <<"bad request">>}, #{}} end),
            [fwd(agent(I), I) || I <- lists:seq(1, 6)],
            await(fun() -> c(forward_lost, rejected) =:= 6 end),
            await(fun() -> held() =:= 0 end),
            barrier(),
            ?assertEqual(6, calls()),
            ?assertEqual(0, c(forward_returned)),
            ?assertEqual(0, c(forward_retried)),
            ?assertEqual(lists:duplicate(6, none), [owed(agent(I)) || I <- lists:seq(1, 6)]),
            assert_balanced(),
            %% two other agents are owed; the node is healthy; the gate is open
            ok = yuzu_gw_guardian_store:mark_owed(agent(7), now_ms() - 5000),
            ok = yuzu_gw_guardian_store:mark_owed(agent(8), now_ms() - 5000),
            up_set(glast_ok_ms, now_ms()),
            _ = drain_gate_reasons(),
            Replays = [A || {A, replay, _} <- tick_signals()],
            ?assertEqual(open, lists:last([none | drain_gate_reasons()])),
            ?assertEqual(lists:sort([agent(7), agent(8)]), lists:sort(Replays))
        end)
    after
        telemetry:detach(Id)
    end.

local_error_is_rejected() ->
    %% the encoder raised inside the client call: the request never left the process
    behave(fun(_, _, _) -> erlang:error({yuzu_gw_local_encode_failed, error, request_too_large}) end),
    fwd(agent(1), 1),
    await(fun() -> c(forward_lost, rejected) =:= 1 end),
    ?assertEqual(1, calls()),
    ?assertEqual(0, c(forward_retried)),
    assert_balanced().

transport_failures_have_no_attempt_limit() ->
    high_threshold(),
    %% one forward is delivered first, so the node is healthy
    fwd(agent(0), 0),
    await(fun() -> c(forward_delivered) =:= 1 end),
    Shapes = [{error, connection_refused},
              {error, too_many_streams},
              {error, {<<"14">>, <<"unavailable">>}, #{}},
              {error, {<<"8">>, <<"exhausted">>}, #{}}],
    behave(fun(N, A, _) ->
               case A of
                   <<"agent-1">> -> lists:nth(((N - 1) rem length(Shapes)) + 1, Shapes);
                   _             -> acked()
               end
           end),
    fwd(agent(1), 1),
    [begin
         await(fun() -> c(forward_retried) >= I end),
         expedite()
     end || I <- lists:seq(1, ?ANSWERED_LIMIT * 2)],
    ?assertEqual(0, given_up()),
    ?assertEqual(1, held()),
    [?assert(c(forward_retried, R) >= 1) || R <- [transport, stream_limit]].

%% CH-2a (UP-3), FLIPPED (#10803, the owner's ruling: never drop on inference): one
%% agent's frame always times out while the others deliver. It ends as returned poison after the
%% limit (every charged try after the first had another agent's delivery after it), well before
%% the TTL, and the agent is owed: the gateway's inference that the report is the problem does
%% not make it lost. The window it cut regrows.
%% The delivered forwards between its tries are the node's health (and keep its
%% failures from being consecutive, so the breaker stays closed).
timeout_poison_ends_as_poison() ->
    fwd(agent(0), 0),
    await(fun() -> c(forward_delivered) =:= 1 end),
    behave(fun(_N, A, _F) ->
               case A of
                   <<"agent-poison">> -> timeout_answer();
                   _ -> acked()
               end
           end),
    fwd(<<"agent-poison">>, 99),
    [begin
         await(fun() -> c(forward_retried, timeout) >= I end),
         fwd(agent(100 + I), I),
         await(fun() -> c(forward_delivered) =:= 1 + I end),
         ?assertEqual(closed, yuzu_gw_upstream:circuit_state()),
         expedite()
     end || I <- lists:seq(1, ?ANSWERED_LIMIT - 1)],
    ?assertEqual(0, c(forward_returned, poison)),
    await(fun() -> c(forward_returned, poison) =:= 1 end),
    ?assertEqual(0, c(forward_lost)),
    ?assertEqual(0, c(forward_returned, attempts)),
    ?assertMatch(#{state := _}, owed(<<"agent-poison">>)),
    ?assertEqual(?ANSWERED_LIMIT, length(calls_of(<<"agent-poison">>))),
    await(fun() -> held() =:= 0 end),
    %% eight halvings left the window at one; deliveries regrow it
    [fwd(agent(200 + I), I) || I <- lists:seq(1, 20)],
    await(fun() -> held() =:= 0 end),
    ?assert(up_get(gwin) >= 20),
    assert_balanced().

%% With nothing delivering, a timeout, an unacknowledged answer or an answered error
%% is an outage, not a poison frame: only the TTL ends it.
counted_failures_in_an_outage_have_no_limit() ->
    high_threshold(),
    Shapes = [timeout_answer(),
              {ok, #{acknowledged => false}, #{}},
              {error, {<<"13">>, <<"internal">>}, #{}},
              {error, timeout}],
    behave(fun(N, _, _) -> lists:nth(((N - 1) rem length(Shapes)) + 1, Shapes) end),
    fwd(agent(1), 1),
    [begin
         await(fun() -> c(forward_retried) >= I end),
         expedite()
     end || I <- lists:seq(1, ?ANSWERED_LIMIT * 2)],
    ?assertEqual(0, given_up()),
    ?assertEqual(1, held()),
    [?assert(c(forward_retried, R) >= 1) || R <- [timeout, unacknowledged, status]].

%% B5 (owner ruling 2026-12-16): the node is healthy when ANY upstream call succeeded in
%% the last 30 s, not only a Guardian forward. A quiet gateway whose only traffic is
%% heartbeats, notifications and registrations must still end a poison frame as attempts
%% before the TTL. No Guardian forward is ever delivered in these tests.
poison_with_a_success_by(SuccessFun) ->
    high_threshold(),
    other(fun() -> {ok, #{acknowledged => true}, #{}} end),
    SuccessFun(),
    barrier(),
    ?assertEqual(0, c(forward_delivered)),
    behave(fun(_N, _A, _F) -> timeout_answer() end),
    fwd(<<"agent-poison">>, 99),
    [begin
         await(fun() -> c(forward_retried, timeout) >= I end),
         expedite()
     end || I <- lists:seq(1, ?ANSWERED_LIMIT - 1)],
    ?assertEqual(0, c(forward_returned, attempts)),
    ?assertEqual(1, held()),
    await(fun() -> c(forward_returned, attempts) =:= 1 end),
    ?assertEqual(?ANSWERED_LIMIT, length(calls_of(<<"agent-poison">>))),
    ?assertEqual(0, c(forward_delivered)),
    await(fun() -> held() =:= 0 end),
    assert_balanced().

poison_ends_as_attempts_when_a_registration_succeeds() ->
    poison_with_a_success_by(fun() -> {ok, _} = yuzu_gw_upstream:proxy_register(#{info => #{}}) end).

poison_ends_as_attempts_when_an_inventory_call_succeeds() ->
    poison_with_a_success_by(fun() -> {ok, _} = yuzu_gw_upstream:proxy_inventory(#{}) end).

poison_ends_as_attempts_when_a_notify_succeeds() ->
    poison_with_a_success_by(
      fun() ->
          ok = yuzu_gw_upstream:notify_stream_status(<<"agent-n">>, <<"s1">>, connected,
                                                     <<"127.0.0.1">>, <<"home">>),
          %% the notice is settled once its (acknowledged) send has been charged
          ok = yuzu_gw_upstream:notify_settled(<<"agent-n">>, <<"s1">>, <<"home">>, self()),
          receive {_, notify_settled} -> ok after 5000 -> erlang:error(notify_not_settled) end
      end).

%% The window is 30 s: a success older than that is no health, so an outage that follows
%% it (nothing since) applies no attempt limit.
a_stale_success_is_an_outage() ->
    high_threshold(),
    other(fun() -> {ok, #{acknowledged => true}, #{}} end),
    {ok, _} = yuzu_gw_upstream:proxy_register(#{info => #{}}),
    barrier(),
    Old = erlang:monotonic_time(millisecond) - 31000,
    up_set(glast_ok_ms, Old),
    behave(fun(_N, _A, _F) -> timeout_answer() end),
    fwd(agent(1), 1),
    [begin
         await(fun() -> c(forward_retried, timeout) >= I end),
         expedite()
     end || I <- lists:seq(1, ?ANSWERED_LIMIT + 3)],
    ?assertEqual(0, given_up()),
    ?assertEqual(1, held()).

answered_errors_hit_the_attempt_limit_only_when_healthy() ->
    high_threshold(),
    %% one forward is delivered first, so the node is healthy
    fwd(agent(0), 0),
    await(fun() -> c(forward_delivered) =:= 1 end),
    behave(fun(_N, A, _F) ->
               case A of
                   <<"agent-poison">> -> {error, {<<"13">>, <<"internal">>}, #{}};
                   _ -> acked()
               end
           end),
    fwd(<<"agent-poison">>, 99),
    [begin
         await(fun() -> c(forward_retried, status) >= I end),
         expedite()
     end || I <- lists:seq(1, ?ANSWERED_LIMIT - 1)],
    ?assertEqual(0, c(forward_returned, attempts)),
    ?assertEqual(1, held()),
    await(fun() -> c(forward_returned, attempts) =:= 1 end),
    ?assertEqual(?ANSWERED_LIMIT, length(calls_of(<<"agent-poison">>))),
    await(fun() -> held() =:= 0 end),
    assert_balanced().

%% B5 combined rule (owner ruling 2026-12-16): the Guardian store is broken for everyone. An
%% earlier delivery (before the failures) is no corroboration, heartbeats-type calls
%% succeed, and every agent's head fails: nothing is the poison, so no `attempts' loss;
%% the entries wait for the TTL, and are delivered when the store works again.
shared_failure_is_not_a_poison_frame() ->
    high_threshold(),
    other(fun() -> {ok, #{acknowledged => true}, #{}} end),
    fwd(agent(0), 0),
    await(fun() -> c(forward_delivered) =:= 1 end),
    {ok, _} = yuzu_gw_upstream:proxy_register(#{info => #{}}),
    Broken = [agent(1), agent(2), agent(3)],
    behave(fun(_N, A, _F) ->
               case lists:member(A, Broken) of
                   true  -> {error, {<<"13">>, <<"internal">>}, #{}};
                   false -> acked()
               end
           end),
    [fwd(A, N) || {A, N} <- lists:zip(Broken, [1, 2, 3])],
    [begin
         await(fun() -> lists:all(fun(A) -> length(calls_of(A)) >= I end, Broken) end),
         await(fun() -> map_size(up_get(guardian_pids)) =:= 0 end),
         expedite()
     end || I <- lists:seq(1, ?ANSWERED_LIMIT + 3)],
    ?assertEqual(0, given_up()),
    ?assertEqual(3, held()),
    %% a first failure may be charged before the others have failed, never more than a few
    ?assert(lists:all(fun(N) -> N < ?ANSWERED_LIMIT end, maps:values(up_get(gfails)))),
    behave(fun(_, _, _) -> acked() end),
    expedite(),
    await(fun() -> c(forward_delivered) =:= 4 end),
    await(fun() -> held() =:= 0 end),
    assert_balanced().

%% FLIPPED (#10803). Two agents whose frames always time out, one agent delivering: the
%% deliveries come after each poison's first failed try, so the failures are its own and both
%% end as returned poison, and both agents are owed (a delivery BEFORE a poison's first failure
%% does not count for that poison).
poison_among_delivering_agents_ends_as_poison() ->
    fwd(agent(0), 0),
    await(fun() -> c(forward_delivered) =:= 1 end),
    behave(fun(_N, A, _F) ->
               case A of
                   <<"agent-poison-", _/binary>> -> timeout_answer();
                   _ -> acked()
               end
           end),
    fwd(<<"agent-poison-1">>, 91),
    fwd(<<"agent-poison-2">>, 92),
    Events = fun() -> c(forward_retried, timeout) + c(forward_returned, poison) end,
    Round = fun Loop(I) when I > 40 -> ok;
                Loop(I) ->
                    case c(forward_returned, poison) of
                        2 -> ok;
                        _ ->
                            Before = Events(),
                            await(fun() -> Events() > Before end),
                            fwd(agent(100 + I), I),
                            await(fun() -> c(forward_delivered) =:= 1 + I end),
                            expedite(),
                            Loop(I + 1)
                    end
            end,
    Round(1),
    ?assertEqual(2, c(forward_returned, poison)),
    ?assertEqual(0, c(forward_lost)),
    ?assertEqual(0, c(forward_returned, attempts)),
    ?assertMatch(#{state := _}, owed(<<"agent-poison-1">>)),
    ?assertMatch(#{state := _}, owed(<<"agent-poison-2">>)),
    await(fun() -> held() =:= 0 end),
    ?assertEqual(closed, yuzu_gw_upstream:circuit_state()),
    assert_balanced().

answered_errors_in_an_outage_have_no_limit() ->
    high_threshold(),
    %% nothing was delivered: an outage, not a poison entry, so only the TTL applies
    behave(fun(_, _, _) -> {error, {<<"13">>, <<"internal">>}, #{}} end),
    fwd(agent(1), 1),
    [begin
         await(fun() -> c(forward_retried, status) >= I end),
         expedite()
     end || I <- lists:seq(1, ?ANSWERED_LIMIT + 3)],
    ?assertEqual(0, given_up()),
    ?assertEqual(1, held()).

worker_death_then_crashed() ->
    behave(fun(_, _, _) -> exit(self(), kill), acked() end),
    fwd(agent(1), 1),
    await(fun() -> c(forward_retried, crashed) =:= 1 end),
    ?assertEqual(1, held()),
    ?assertEqual(0, given_up()),
    expedite(),
    await(fun() -> c(forward_returned, crashed) =:= 1 end),
    await(fun() -> held() =:= 0 end),
    ?assertEqual(2, calls()),
    assert_balanced().

%% CH-4 (UP-4): the timeout the client is given is upstream_rpc_timeout_ms, as for the
%% proxied calls, not the fixed 5000 ms.
send_uses_the_configured_rpc_timeout() ->
    fwd(agent(1), 1),
    await(fun() -> c(forward_delivered) =:= 1 end),
    ?assertEqual(5000, ets:lookup_element(?CNT, last_timeout, 2)),
    application:set_env(yuzu_gw, upstream_rpc_timeout_ms, 15000),
    fwd(agent(2), 2),
    await(fun() -> c(forward_delivered) =:= 2 end),
    ?assertEqual(15000, ets:lookup_element(?CNT, last_timeout, 2)).

%% CH-3 (UP-5): workers are linked to the upstream process, so killing it (which runs no
%% terminate/2) leaves none of them alive, twice over, and the number alive never
%% exceeds the window. An entry in flight at both kills is given up as crashed.
upstream_kill_leaves_no_worker() ->
    restart_upstream([{guardian_forward_max_inflight, 4}]),
    block_workers(),
    [fwd(agent(I), I) || I <- lists:seq(1, 10)],
    Gen1 = [W || {W, _} <- [entered() || _ <- lists:seq(1, 4)]],
    barrier(),
    ?assertEqual(4, map_size(up_get(guardian_pids))),
    kill_upstream(),
    await(fun() -> lists:all(fun(W) -> not is_process_alive(W) end, Gen1) end),
    start_upstream(),
    Gen2 = [W || {W, _} <- [entered() || _ <- lists:seq(1, 4)]],
    barrier(),
    ?assertEqual(4, map_size(up_get(guardian_pids))),
    ?assertEqual([], [W || W <- Gen1, is_process_alive(W)]),
    ?assert(length([W || W <- Gen1 ++ Gen2, is_process_alive(W)]) =< 4),
    kill_upstream(),
    await(fun() -> lists:all(fun(W) -> not is_process_alive(W) end, Gen1 ++ Gen2) end),
    behave(fun(_, _, _) -> acked() end),
    start_upstream(),
    await(fun() -> held() =:= 0 end),
    ?assertEqual(10, c(forward_delivered) + c(forward_returned, crashed)),
    ?assert(c(forward_returned, crashed) >= 1),
    assert_balanced().

kill_upstream() ->
    exit(whereis(yuzu_gw_upstream), kill),
    await(fun() -> whereis(yuzu_gw_upstream) =:= undefined end).

%% CH-2b (UP-10): a send whose RPC never returns is killed at the gateway's deadline
%% (the RPC timeout plus 2 s) and held again as a timeout, and the expiry sweep does not
%% stop at it: the entries behind it still end as ttl.
hung_worker_is_killed_and_the_sweep_goes_on() ->
    application:set_env(yuzu_gw, upstream_rpc_timeout_ms, 100),
    block_workers(),
    fwd(agent(1), 1),
    {W, _} = entered(),
    barrier(),
    trip_open(),
    Ttl = yuzu_gw_guardian_store:ttl_ms(),
    Old = erlang:monotonic_time(millisecond) - Ttl - 1000,
    %% the hung send's own entry is past the TTL too: it is the oldest and in flight
    [#{seq := Seq1}] = yuzu_gw_guardian_store:scan(),
    true = ets:update_element(yuzu_gw_guardian_hold, Seq1, {5, Old}),
    [begin
         {ok, S} = yuzu_gw_guardian_store:admit(agent(I), frame(I), Old),
         telemetry:execute([yuzu, gw, guardian, forward_accepted], #{count => 1}, #{}),
         gen_server:cast(yuzu_gw_upstream, {guardian_wake, S, agent(I)})
     end || I <- [2, 3]],
    barrier(),
    yuzu_gw_upstream ! guardian_tick,
    await(fun() -> c(forward_returned, ttl) =:= 2 end),
    ?assert(is_process_alive(W)),
    ?assertEqual(1, held()),
    %% the deadline: the worker is killed, the send counts as a timeout
    await(fun() -> not is_process_alive(W) end),
    await(fun() -> c(forward_retried, timeout) =:= 1 end),
    await(fun() -> map_size(up_get(guardian_pids)) =:= 0 end),
    yuzu_gw_upstream ! guardian_tick,
    await(fun() -> c(forward_returned, ttl) =:= 3 end),
    await(fun() -> held() =:= 0 end),
    assert_balanced().

ttl_at_dequeue() ->
    Ttl = yuzu_gw_guardian_store:ttl_ms(),
    Old = erlang:monotonic_time(millisecond) - Ttl - 1000,
    {ok, Seq} = yuzu_gw_guardian_store:admit(agent(1), frame(1), Old),
    telemetry:execute([yuzu, gw, guardian, forward_accepted], #{count => 1}, #{}),
    gen_server:cast(yuzu_gw_upstream, {guardian_wake, Seq, agent(1)}),
    await(fun() -> c(forward_returned, ttl) =:= 1 end),
    barrier(),
    ?assertEqual(0, calls()),
    ?assertEqual(0, held()),
    assert_balanced().

ttl_sweep_while_open() ->
    trip_open(),
    Ttl = yuzu_gw_guardian_store:ttl_ms(),
    Old = erlang:monotonic_time(millisecond) - Ttl - 1000,
    Seqs = [begin
                {ok, S} = yuzu_gw_guardian_store:admit(agent(I), frame(I), Old),
                telemetry:execute([yuzu, gw, guardian, forward_accepted], #{count => 1}, #{}),
                gen_server:cast(yuzu_gw_upstream, {guardian_wake, S, agent(I)}),
                S
            end || I <- lists:seq(1, 3)],
    %% a fresh one behind them
    fwd(agent(9), 9),
    barrier(),
    ?assertEqual(4, held()),
    yuzu_gw_upstream ! guardian_tick,
    await(fun() -> c(forward_returned, ttl) =:= 3 end),
    barrier(),
    ?assertEqual(1, held()),
    ?assertEqual(0, calls()),
    ?assertEqual([], [S || S <- Seqs, yuzu_gw_guardian_store:take(S) =/= gone]),
    assert_balanced().

%% qe-1 (ret-1): more expired entries than one slice holds, the gate shut. One tick
%% starts the chain; the continue messages clear the rest; a fresh admit afterwards is
%% accepted, not refused by the caps the expired frames were holding. Mutant check: with
%% the continue message not sent, only one slice (1000) expires and this test fails.
ttl_sweep_burst_clears_in_slices() ->
    trip_open(),
    Total = 2500,
    seed_expired(Total, false, true),
    fwd(agent(Total + 1), Total + 1),
    barrier(),
    yuzu_gw_upstream ! guardian_tick,
    await(fun() -> c(forward_returned, ttl) =:= Total end),
    await(fun() -> up_get(gsweep) =:= false end),
    %% the fresh one is held, nothing was sent, the caps are free again
    ?assertEqual(1, held()),
    ?assertEqual(0, calls()),
    ?assertEqual(Total, c(forward_returned, ttl)),
    fwd(agent(Total + 2), Total + 2),
    ?assertEqual(Total + 2, c(forward_accepted)),
    ?assertEqual(0, c(forward_returned, queue_full)),
    barrier(),
    ?assertEqual(2, held()),
    assert_balanced().

%% The chain, driven by hand on a copy of the state (the real process is suspended, so
%% nothing else sweeps or sends): the first tick starts ONE chain, ticks that arrive
%% while it is live start nothing, and every slice's continue message is the only one in
%% the mailbox. Mutant check: a tick that ignores the live chain leaves two.
sweep_chain_is_never_duplicated() ->
    trip_open(),
    Total = 2500,
    %% suspended before the rows exist: the process's own 1 s tick cannot sweep them
    ok = sys:suspend(yuzu_gw_upstream),
    try
        seed_expired(Total, false, false),
        State0 = sys:get_state(yuzu_gw_upstream),
        {noreply, S1} = yuzu_gw_upstream:handle_info(guardian_tick, State0),
        ?assertEqual(true, element(up_index(gsweep), S1)),
        ?assertEqual(1, queued(guardian_sweep_continue)),
        {Slices, SEnd} = sweep_chain(S1, 1),
        %% at least two slices, and every slice clears at least one entry
        ?assert(Slices >= 2),
        ?assert(Slices =< Total + 1),
        ?assertEqual(false, element(up_index(gsweep), SEnd)),
        ?assertEqual(0, queued(guardian_sweep_continue)),
        ?assertEqual(Total, c(forward_returned, ttl)),
        ?assertEqual(0, held())
    after
        ok = sys:resume(yuzu_gw_upstream)
    end,
    assert_balanced().

sweep_chain(State, Slices) ->
    case element(up_index(gsweep), State) of
        false ->
            {Slices, State};
        true ->
            %% a tick while the chain is live starts nothing
            {noreply, T} = yuzu_gw_upstream:handle_info(guardian_tick, State),
            ?assertEqual(1, queued(guardian_sweep_continue)),
            receive guardian_sweep_continue -> ok after 0 -> erlang:error(no_continue) end,
            {noreply, Next} = yuzu_gw_upstream:handle_info(guardian_sweep_continue, T),
            ?assert(queued(guardian_sweep_continue) =< 1),
            sweep_chain(Next, Slices + 1)
    end.

%% UP-2: the entries are held "in flight" in the table (so the sweep, which skips
%% those, does not take them) and indexed; the breaker is closed and the drain meets
%% them all expired. One handler call must not clear them all: the drain stops on its
%% budget and sends itself ONE continue message. Driven by hand on a copy of the state
%% with the real process suspended. Mutant check: a drain that never stops, or one that
%% never sends the continue, fails here.
dequeue_expiry_is_sliced() ->
    trip_open(),
    Total = 20000,
    %% suspended before the rows exist: the process's own 1 s tick cannot touch them
    ok = sys:suspend(yuzu_gw_upstream),
    try
        Seqs = seed_expired(Total, true, false),
        State0 = sys:get_state(yuzu_gw_upstream),
        Indexed = lists:foldl(
                    fun({I, Seq}, S) ->
                        {noreply, S1} = yuzu_gw_upstream:handle_cast({guardian_wake, Seq, agent(I)}, S),
                        S1
                    end, State0, lists:zip(lists:seq(1, Total), Seqs)),
        ?assertEqual(Total, held()),
        Closed = setelement(up_index(cb_state), Indexed, closed),
        {noreply, S2} = yuzu_gw_upstream:handle_info(guardian_drain_continue, Closed),
        %% the first call stopped on its budget: part of the backlog is still held
        ?assert(held() > 0),
        ?assertEqual(true, element(up_index(gdrain_cont), S2)),
        ?assertEqual(1, queued(guardian_drain_continue)),
        {Slices, SEnd} = drain_chain(S2, 1),
        ?assert(Slices >= 2),
        ?assert(Slices =< Total + 1),
        ?assertEqual(false, element(up_index(gdrain_cont), SEnd)),
        ?assertEqual(Total, c(forward_returned, ttl)),
        ?assertEqual(0, held()),
        ?assertEqual(0, calls()),
        ?assertEqual(#{}, element(up_index(guardian_pids), SEnd))
    after
        ok = sys:resume(yuzu_gw_upstream)
    end,
    assert_balanced().

drain_chain(State, Slices) ->
    case element(up_index(gdrain_cont), State) of
        false ->
            {Slices, State};
        true ->
            receive guardian_drain_continue -> ok after 0 -> erlang:error(no_continue) end,
            {noreply, Next} = yuzu_gw_upstream:handle_info(guardian_drain_continue, State),
            ?assert(queued(guardian_drain_continue) =< 1),
            drain_chain(Next, Slices + 1)
    end.

%% How many copies of Msg wait in this process's mailbox.
queued(Msg) ->
    {messages, Ms} = process_info(self(), messages),
    length([M || M <- Ms, M =:= Msg]).

%% perf-3: handle_cast of a wake-up, run here on a copy of the state with waiters that
%% release_settled would release (their keys are not held), leaves them alone; a handler
%% that does settle (the tick) releases them. The breaker is set open so the Guardian
%% drain starts nothing from this process.
%% COD-R3-01: S1 proved the agent keeps no copy (its row is `no_custody', bound to S1). While the
%% registry names nobody, S2's report is given up: it is counted returned and must be owed, as a
%% sessionless `owed' row. When the registry names S2 again the tick asks the agent to replay.
silent_registry_over_no_custody_is_replayed_for_the_returning_session() ->
    with_spy_sessions([agent(1)], fun() ->
        A = agent(1),
        S2 = <<"s-", A/binary>>,
        {ok, {Pid, S2}} = yuzu_gw_registry:lookup_local_session(A),
        Old = yuzu_gw_guardian_signal:new_id(),
        {ok, created, _} = yuzu_gw_guardian_store:mark(A, #{session => <<"s1">>, peer => <<"10.0.0.1">>,
                                                           from => session}, now_ms() - 5000, Old),
        {ok, _} = yuzu_gw_guardian_store:no_custody(A),
        ?assertMatch(#{state := no_custody, session := <<"s1">>}, yuzu_gw_guardian_store:owed(A)),
        ok = yuzu_gw_registry:deregister_agent(A),
        await(fun() -> yuzu_gw_registry:lookup_local_session(A) =:= error end),
        ok = yuzu_gw_guardian:give_up(A, ttl, 1, #{session => S2, peer => <<"10.0.0.1">>,
                                                   from => upstream}),
        ?assertEqual(1, c(forward_returned, ttl)),
        ?assertEqual(0, c(forward_lost)),
        #{hold_id := New} = Row = yuzu_gw_guardian_store:owed(A),
        ?assertMatch(#{state := owed, session := undefined, hold_acked := false}, Row),
        ?assertNotEqual(Old, New),
        ?assertEqual(0, yuzu_gw_guardian_store:no_custody_count()),
        %% the registry recovers, naming S2: the report is replayed, not left uncounted
        ok = yuzu_gw_registry:register_agent(A, Pid, S2, [], <<>>),
        up_set(glast_ok_ms, now_ms()),
        ?assertEqual([{A, replay, false}], [S || {A0, _, _} = S <- tick_signals(), A0 =:= A])
    end).

%% COD-R3-04: an `asked' agent's replayed frame is admitted 59.9 s into the 60 s inactivity window, but
%% its session dies before the wake-up. The tick's repair indexes the frame; a wake-up would have
%% stamped the agent's replay activity, so the same tick's timeout pass must not time the round out.
a_reindexed_frame_extends_the_replay_deadline() ->
    with_spy_sessions([agent(1)], fun() ->
        A = agent(1),
        ok = yuzu_gw_guardian_store:mark_owed(A, #{session => <<"s-", A/binary>>,
                                                  peer => <<"10.0.0.1">>, from => session},
                                              now_ms() - 5000),
        up_set(glast_ok_ms, now_ms()),
        ?assertEqual([{A, replay, false}], tick_signals()),
        #{ask_id := AskId} = yuzu_gw_guardian_store:owed(A),
        AgedAsk = now_ms() - 59900,
        {ok, _} = yuzu_gw_guardian_store:release_ask(A, AskId, undefined),
        {ok, _} = yuzu_gw_guardian_store:ask(A, AskId, AgedAsk),
        {sig, _Frames, Absent, ProbeMs, _Acks, _AckCount} = up_get(gsig),
        up_set(gsig, {sig, #{A => AgedAsk}, Absent, ProbeMs, #{}, 0}),
        _ = drain_signals(),
        {_, Ref} = spawn_monitor(
                     fun() ->
                         put({yuzu_gw_guardian_store, die_at}, admit_row),
                         _ = yuzu_gw_upstream:forward_guardian_message(
                               A, frame(9), #{session => <<"s-", A/binary>>, peer => <<"10.0.0.1">>})
                     end),
        receive {'DOWN', Ref, process, _, killed} -> ok after 5000 -> erlang:error(not_killed) end,
        timer:sleep(150),
        yuzu_gw_upstream ! guardian_tick,
        await(fun() -> c(forward_delivered) =:= 1 end),
        barrier(),
        ?assertEqual(1, c(forward_recovered)),
        %% still out, no timeout, no hold sent for one
        ?assertEqual([], [S || {A0, _, _} = S <- drain_signals(), A0 =:= A]),
        ?assertMatch(#{state := asked, unanswered := 0, ask_id := AskId},
                     yuzu_gw_guardian_store:owed(A))
    end).

%% COD-R3-03: an unrelated dead reservation triggers a repair while a LIVE admission is paused after
%% its row insert and before its accepted count. The repair's reindex stops at the sequence number
%% it read with the gate up, so it does not queue the live row: nothing is delivered until the
%% admission has counted accepted, and then once.
a_live_admission_is_accepted_before_it_is_delivered_during_a_repair() ->
    Test = self(),
    forward_killed_at(admit_bytes, agent(1), 1),
    meck:new(yuzu_gw_guardian_store, [passthrough, no_link]),
    try
        %% Pause the upstream INSIDE the post-repair scan, after the repair gate has dropped
        %% (and the mark was read): a live admission can now insert and pause at admit_row.
        meck:expect(yuzu_gw_guardian_store, scan_index, 1,
                    fun(HighWater) ->
                        Test ! {scan_ready, self()},
                        receive resume_scan -> ok end,
                        meck:passthrough([HighWater])
                    end),
        yuzu_gw_upstream ! guardian_tick,
        Up = receive {scan_ready, UpPid} -> UpPid after 5000 -> erlang:error(no_scan) end,
        P = spawn(fun() ->
                      put({yuzu_gw_guardian_store, pause_at}, {admit_row, Test}),
                      ok = yuzu_gw_upstream:forward_guardian_message(agent(2), frame(2)),
                      Test ! {admission_done, self()}
                  end),
        try
            receive {paused, P, admit_row} -> ok after 5000 -> erlang:error(no_pause) end,
            Up ! resume_scan,
            barrier(),
            %% the row is held, its accepted count not yet made: nothing is queued or sent
            ?assertEqual(0, c(forward_delivered)),
            ?assertEqual(0, c(forward_accepted)),
            ?assertEqual(0, c(forward_recovered)),
            ?assertEqual(0, calls())
        after
            P ! resume
        end,
        receive {admission_done, P} -> ok after 5000 -> erlang:error(no_done) end,
        await(fun() -> c(forward_delivered) =:= 1 end),
        barrier(),
        ?assertEqual(1, c(forward_accepted)),
        ?assertEqual(0, c(forward_recovered)),
        ?assertEqual([frame(2)], calls_of(agent(2))),
        ?assertEqual(1, calls()),
        ?assertEqual(0, given_up()),
        assert_balanced()
    after
        catch meck:unload(yuzu_gw_guardian_store)
    end.

%% COD-R3-03, at the store: the mark a repair returns is the sequence number allocated when it held
%% the gate, and a scan bounded by it leaves out an entry admitted after.
repair_mark_bounds_the_scan() ->
    forward_killed_at(admit_row, agent(1), 1),
    {ok, Late0} = yuzu_gw_guardian_store:admit(agent(2), frame(2), #{}, now_ms()),
    {repaired, Mark} = yuzu_gw_guardian_store:settle_marked(),
    {ok, Late1} = yuzu_gw_guardian_store:admit(agent(3), frame(3), #{}, now_ms()),
    ?assert(Mark >= Late0),
    ?assert(Late1 > Mark),
    Seqs = [Seq || #{seq := Seq} <- yuzu_gw_guardian_store:scan_index(Mark)],
    ?assert(lists:member(Late0, Seqs)),
    ?assertNot(lists:member(Late1, Seqs)),
    ?assertEqual(clean, yuzu_gw_guardian_store:settle_marked()),
    ?assert(lists:member(Late1, [Seq || #{seq := Seq} <- yuzu_gw_guardian_store:scan_index()])).

%% A session killed (as a kill, no `after' runs) at Point of the admit while it forwards one
%% event; it must really have died there.
forward_killed_at(Point, Agent, N) ->
    {_, Ref} = spawn_monitor(
                 fun() ->
                     put({yuzu_gw_guardian_store, die_at}, Point),
                     _ = yuzu_gw_upstream:forward_guardian_message(Agent, frame(N), #{peer => <<"10.0.0.1">>})
                 end),
    receive {'DOWN', Ref, process, _, killed} -> ok
    after 5000 -> erlang:error(session_not_killed)
    end.

%% The row is written, the session dies before it counts the event or wakes the upstream
%% process: nothing but the dead reservation says the row exists. The tick's repair finds it
%% and the upstream indexes the row, so the event is sent and delivered, not left to expire.
%% It was never counted accepted (the session died first): the documented over-count by one.
session_killed_before_the_wake_is_indexed_and_delivered() ->
    forward_killed_at(admit_row, agent(1), 1),
    barrier(),
    ?assertEqual(1, held()),
    ?assertEqual(0, c(forward_accepted)),
    ?assertEqual(0, calls()),
    yuzu_gw_upstream ! guardian_tick,
    await(fun() -> c(forward_delivered) =:= 1 end),
    await(fun() -> held() =:= 0 end),
    ?assertEqual([{agent(1), frame(1)}], call_log()),
    ?assertEqual(1, c(forward_recovered)),
    ?assertEqual(0, given_up()),
    %% the next tick has nothing to repair and sends nothing again
    yuzu_gw_upstream ! guardian_tick,
    barrier(),
    ?assertEqual(1, calls()),
    ?assertEqual(1, c(forward_recovered)).

%% Killed once the wake-up is cast and counted but before the reservation ends: the upstream
%% already queued the row (the breaker is open, so it stays queued and held), the repair that
%% follows must index nothing and count nothing recovered, and the event is sent once.
session_killed_after_the_wake_is_delivered_once() ->
    trip_open(),
    forward_killed_at(admit_woken, agent(1), 1),
    barrier(),
    ?assertEqual(1, held()),
    ?assertEqual(1, yuzu_gw_guardian_queue:size(up_get(gq))),
    ?assertEqual(1, c(forward_accepted)),
    yuzu_gw_upstream ! guardian_tick,
    barrier(),
    ?assertEqual(0, c(forward_recovered)),
    ?assertEqual(1, yuzu_gw_guardian_queue:size(up_get(gq))),
    ?assertEqual(0, calls()),
    half_open(),
    await(fun() -> c(forward_delivered) =:= 1 end),
    await(fun() -> held() =:= 0 end),
    ?assertEqual(1, calls()),
    ?assertEqual(0, given_up()),
    assert_balanced().

wake_does_not_settle() ->
    State0 = sys:get_state(yuzu_gw_upstream),
    Key = {<<"agent-w">>, <<"session">>, <<"home">>},
    Waiters = #{Key => [self()]},
    State1 = setelement(up_index(cb_state), setelement(up_index(settle_waiters), State0, Waiters),
                        open),
    {noreply, State2} = yuzu_gw_upstream:handle_cast({guardian_wake, 1000000, agent(77)}, State1),
    ?assertEqual(Waiters, element(up_index(settle_waiters), State2)),
    receive {_, notify_settled} -> erlang:error(wake_released_a_waiter) after 0 -> ok end,
    %% control: an event that does settle releases the same waiter
    {noreply, State3} = yuzu_gw_upstream:handle_info(guardian_tick, State1),
    ?assertEqual(#{}, element(up_index(settle_waiters), State3)),
    receive {_, notify_settled} -> ok after 1000 -> erlang:error(tick_did_not_release) end.

%% Admit N entries stamped older than the TTL; InFlight marks each in flight in the
%% table (the sweep skips those); Wake casts the wake-up for each. Returns the Seqs.
seed_expired(N, InFlight, Wake) ->
    Ttl = yuzu_gw_guardian_store:ttl_ms(),
    Old = erlang:monotonic_time(millisecond) - Ttl - 1000,
    [begin
         {ok, S} = yuzu_gw_guardian_store:admit(agent(I), frame(I), Old),
         InFlight andalso ets:update_element(yuzu_gw_guardian_hold, S, {7, true}),
         telemetry:execute([yuzu, gw, guardian, forward_accepted], #{count => 1}, #{}),
         Wake andalso gen_server:cast(yuzu_gw_upstream, {guardian_wake, S, agent(I)}),
         S
     end || I <- lists:seq(1, N)].

drain_window_halves_and_regrows() ->
    ?assertEqual(?MAX_INFLIGHT, up_get(gwin)),
    %% two unacknowledged answers: 50 -> 25 -> 12
    behave(sequence([{ok, #{acknowledged => false}, #{}}, {ok, #{acknowledged => false}, #{}},
                     acked()])),
    fwd(agent(1), 1),
    await(fun() -> c(forward_retried, unacknowledged) =:= 1 end),
    ?assertEqual(25, up_get(gwin)),
    expedite(),
    await(fun() -> c(forward_retried, unacknowledged) =:= 2 end),
    ?assertEqual(12, up_get(gwin)),
    expedite(),
    await(fun() -> c(forward_delivered) =:= 1 end),
    %% one delivery regrows it by one
    ?assertEqual(13, up_get(gwin)),
    %% a timeout halves it too
    behave(sequence([{error, {<<"4">>, <<"deadline">>}, #{}}, acked()])),
    fwd(agent(2), 2),
    await(fun() -> c(forward_retried, timeout) =:= 1 end),
    ?assertEqual(6, up_get(gwin)),
    expedite(),
    await(fun() -> c(forward_delivered) =:= 2 end),
    ?assertEqual(7, up_get(gwin)),
    %% the window never falls below one
    up_set(gwin, 1),
    behave(sequence([{ok, #{acknowledged => false}, #{}}, acked()])),
    fwd(agent(3), 3),
    await(fun() -> c(forward_retried, unacknowledged) =:= 3 end),
    ?assertEqual(1, up_get(gwin)),
    %% the window bounds the workers in flight
    block_workers(),
    expedite(),
    {W, _} = entered(),
    fwd(agent(4), 4),
    barrier(),
    ?assertEqual(1, map_size(up_get(guardian_pids))),
    release(W, acked()),
    {W2, _} = entered(),
    release(W2, acked()),
    await(fun() -> held() =:= 0 end).

per_agent_order_with_a_retry() ->
    %% the second frame of agent 1 fails once; agent 1's third is never sent before it
    behave(fun(N, A, F) ->
               case {A, F} of
                   {<<"agent-1">>, #{payload := <<2:32>>}} when N < 4 ->
                       case ets:lookup(?CNT, failed_two) of
                           [] -> ets:insert(?CNT, {failed_two, true}),
                                 {error, connection_refused};
                           _ -> acked()
                       end;
                   _ -> acked()
               end
           end),
    [fwd(<<"agent-1">>, N) || N <- [1, 2, 3, 4]],
    await(fun() -> c(forward_delivered) =:= 4 end),
    ?assertEqual([frame(1), frame(2), frame(2), frame(3), frame(4)], calls_of(<<"agent-1">>)),
    assert_balanced().

agents_are_served_in_turn() ->
    %% window 1: strictly one send at a time; two agents each with three frames
    up_set(gwin, 1),
    up_set(gwin_max, 1),
    block_workers(),
    [fwd(<<"agent-a">>, N) || N <- [1, 2, 3]],
    [fwd(<<"agent-b">>, N) || N <- [1, 2, 3]],
    Order = [begin
                 {W, A} = entered(),
                 release(W, acked()),
                 A
             end || _ <- lists:seq(1, 6)],
    await(fun() -> c(forward_delivered) =:= 6 end),
    %% the agent with the deep backlog does not starve the other
    ?assertNotEqual([<<"agent-a">>, <<"agent-a">>, <<"agent-a">>, <<"agent-b">>, <<"agent-b">>,
                     <<"agent-b">>], Order),
    ?assertEqual(3, length([A || A <- Order, A =:= <<"agent-a">>])).

refusals_are_lost_not_accepted() ->
    block_workers(),
    Agent = <<"agent-full">>,
    %% the per-agent bound is 512 by default: lower it with a restart
    restart_upstream([]),
    ok = persistent_term:put({?MODULE, noop}, ok),
    yuzu_gw_guardian_store:delete_table(),
    application:set_env(yuzu_gw, guardian_hold_max_per_agent, 16),
    ok = ensure_small_cap_table(),
    [fwd(Agent, N) || N <- lists:seq(1, 16)],
    Before = yuzu_gw_guardian_store:scan(),
    [fwd(Agent, N) || N <- lists:seq(17, 22)],
    ?assertEqual(16, c(forward_accepted)),
    ?assertEqual(6, c(forward_returned, agent_full)),
    %% a refusal that the agent can be asked to send again is returned, never lost
    ?assertEqual(0, c(forward_lost)),
    ?assertEqual(0, c(forward_dropped)),
    %% no held entry was touched
    Seqs = fun(Es) -> [{maps:get(seq, E), maps:get(frame, E)} || E <- Es] end,
    ?assertEqual(Seqs(Before), Seqs(yuzu_gw_guardian_store:scan())),
    persistent_term:erase({?MODULE, noop}),
    %% another agent is not affected by this agent's bound
    fwd(<<"agent-other">>, 1),
    ?assertEqual(17, c(forward_accepted)),
    %% every wake-up sent so far is handled before the table goes: a wake-up handled
    %% against a table that is gone would crash the upstream process (a badarg in
    %% take/1), which is noise this test caused, not behaviour under test
    barrier(),
    %% the byte bound and the count bound name their own reasons
    yuzu_gw_guardian_store:delete_table(),
    application:set_env(yuzu_gw, guardian_hold_max_bytes, 1048576),
    %% 1 MiB is below the 8 MiB minimum: the test seam of ensure_table/2 lowers it
    ok = yuzu_gw_guardian_store:ensure_table(fun() -> undefined end,
                                             #{min_max_bytes => 1048576, max_frame_bytes => 1048576}),
    Big = #{plugin => <<"__guard__">>, payload => <<1>>, output => binary:copy(<<0>>, 900000)},
    ok = yuzu_gw_upstream:forward_guardian_message(<<"b1">>, Big),
    ok = yuzu_gw_upstream:forward_guardian_message(<<"b2">>, Big),
    ?assertEqual(1, c(forward_returned, bytes_full)).

%% #11101: with the hold half full of frames from agents that keep a copy, a further one is
%% returned (the agent is owed and asked to send it again), never lost, and a report of an agent
%% that keeps none is still held.
marked_frames_leave_room_for_agents_with_no_copy() ->
    block_workers(),
    yuzu_gw_guardian_store:delete_table(),
    application:set_env(yuzu_gw, guardian_hold_max, 1000),
    ok = yuzu_gw_guardian_store:ensure_table(),
    trip_open(),
    Marked = (frame(1))#{output => <<"ack1">>},
    [ok = yuzu_gw_upstream:forward_guardian_message(agent(I rem 10), Marked)
     || I <- lists:seq(1, 500)],
    ok = yuzu_gw_upstream:forward_guardian_message(<<"keeper">>, Marked),
    fwd(<<"no-copy">>, 1),
    barrier(),
    ?assertEqual(501, c(forward_accepted)),
    ?assertEqual(1, c(forward_returned, queue_full)),
    ?assertEqual(0, c(forward_lost)),
    ?assertMatch(#{state := owed}, owed(<<"keeper">>)),
    ?assertEqual(1, yuzu_gw_guardian_store:agent_count(<<"no-copy">>)),
    assert_balanced().

%% CH-5 (sec-1 fairness): with the breaker open nothing drains, so the hold fills. One
%% agent of 100 KiB frames takes only its own byte share (1/16 of the budget, never below
%% 1 MiB); ten agents of small frames are all accepted; every refusal is agent_full and
%% the counters balance.
byte_hog_is_refused_others_accepted() ->
    yuzu_gw_guardian_store:delete_table(),
    application:set_env(yuzu_gw, guardian_hold_max_bytes, 100 * 1048576),
    ok = yuzu_gw_guardian_store:ensure_table(),
    trip_open(),
    Hog = <<"agent-hog">>,
    Big = #{plugin => <<"__guard__">>, action => <<"event">>,
            payload => binary:copy(<<0>>, 102400)},
    Share = yuzu_gw_guardian_store:agent_bytes_limit(100 * 1048576),
    Fit = Share div yuzu_gw_guardian_store:frame_bytes(Big),
    ?assert(Fit >= 5),
    ?assert(Fit < 512),
    [ok = yuzu_gw_upstream:forward_guardian_message(Hog, Big) || _ <- lists:seq(1, Fit + 4)],
    Others = [agent(I) || I <- lists:seq(1, 10)],
    [fwd(A, 1) || A <- Others],
    barrier(),
    ?assertEqual(Fit + 10, c(forward_accepted)),
    ?assertEqual(4, c(forward_returned, agent_full)),
    ?assertEqual(0, c(forward_returned, bytes_full)),
    ?assertEqual(0, c(forward_returned, queue_full)),
    ?assertEqual(Fit, yuzu_gw_guardian_store:agent_count(Hog)),
    ?assert(yuzu_gw_guardian_store:agent_bytes(Hog) =< Share),
    ?assertEqual([1 || _ <- Others], [yuzu_gw_guardian_store:agent_count(A) || A <- Others]),
    ?assertEqual(Fit + 10, held()),
    ?assertEqual(0, calls()),
    assert_balanced().

%% qe-2: the bound is on the encoded request, measured by the real encode_request/2.
encode_request_size_bound() ->
    Type = 'yuzu.gateway.v1.ForwardGuardianRequest',
    Max = 4194304,
    Req = fun(N) -> #{agent_id => <<"agent-1">>,
                      response => #{plugin => <<"__guard__">>, action => <<"event">>,
                                    payload => binary:copy(<<0>>, N)}} end,
    Size = fun(N) -> byte_size(gateway_pb:encode_msg(Req(N), Type)) end,
    %% the largest payload whose request still fits, found on the real encoder
    N0 = lists:last([N || N <- lists:seq(Max - 64, Max), Size(N) =< Max]),
    ?assertEqual(Max, Size(N0)),
    ?assertEqual(Max, byte_size(yuzu_gw_upstream:encode_request(Req(N0), Type))),
    ?assertError({yuzu_gw_local_encode_failed, error, request_too_large},
                 yuzu_gw_upstream:encode_request(Req(N0 + 1), Type)),
    ?assert(byte_size(yuzu_gw_upstream:encode_request(Req(N0 - 100), Type)) < Max).

%% The payload cap (128 KiB, measured on the payload field): a frame one byte over is
%% refused at admission, counted lost{too_large}, never accepted and never sent or held; a
%% frame at the cap is accepted, sent and delivered. Both run through the real admission.
payload_over_the_cap_is_refused_as_too_large() ->
    Frame = fun(N) -> #{plugin => <<"__guard__">>, action => <<"event">>,
                        payload => binary:copy(<<0>>, N)} end,
    Cap = yuzu_gw_guardian_store:max_payload_bytes(),
    ok = yuzu_gw_upstream:forward_guardian_message(agent(1), Frame(Cap + 1)),
    ?assertEqual(1, c(forward_lost, too_large)),
    ?assertEqual(0, c(forward_accepted)),
    ?assertEqual(0, held()),
    ?assertEqual(0, yuzu_gw_guardian_store:agent_count(agent(1))),
    %% the whole report is capped too: a small payload with the bulk in `output' or `error'
    Bulk = binary:copy(<<0>>, yuzu_gw_guardian_store:max_frame_bytes()),
    ok = yuzu_gw_upstream:forward_guardian_message(agent(3), (Frame(1))#{output => Bulk}),
    ok = yuzu_gw_upstream:forward_guardian_message(agent(4),
                                                   (Frame(1))#{error => #{message => Bulk}}),
    ?assertEqual(3, c(forward_lost, too_large)),
    ?assertEqual(0, held()),
    ok = yuzu_gw_upstream:forward_guardian_message(agent(2), Frame(Cap)),
    await(fun() -> c(forward_delivered) =:= 1 end),
    ?assertEqual(1, c(forward_accepted)),
    ?assertEqual(3, given_up()),
    ?assertEqual(1, calls()),
    assert_balanced().

%% qe-2: an oversized frame (its bulk in `output': a payload over 128 KiB is refused at
%% admission, so only a field the cap does not measure can reach the encoder) is admitted
%% (it is under the agent's byte share), runs the
%% real encoder in the worker, and ends as lost{rejected} after ONE attempt; one just
%% under the bound reaches the client and is delivered.
oversized_frame_is_rejected_through_the_real_encoder() ->
    persistent_term:put({?MODULE, encode}, true),
    %% the whole-frame bound is lifted for this test: the encoder is under test, not the cap
    yuzu_gw_guardian_store:delete_table(),
    ok = yuzu_gw_guardian_store:ensure_table(fun() -> undefined end,
                                             #{max_frame_bytes => 16 * 1048576}),
    Over = #{plugin => <<"__guard__">>, action => <<"event">>,
             payload => <<1>>, output => binary:copy(<<0>>, 4194304 + 1)},
    ok = yuzu_gw_upstream:forward_guardian_message(agent(1), Over),
    await(fun() -> c(forward_lost, rejected) =:= 1 end),
    ?assertEqual(1, calls()),
    ?assertEqual(0, c(forward_retried)),
    ?assertEqual(0, held()),
    Under = #{plugin => <<"__guard__">>, action => <<"event">>,
              payload => <<1>>, output => binary:copy(<<0>>, 4194304 - 1024)},
    ok = yuzu_gw_upstream:forward_guardian_message(agent(2), Under),
    await(fun() -> c(forward_delivered) =:= 1 end),
    ?assertEqual(2, calls()),
    ?assertEqual(1, c(forward_lost, rejected)),
    assert_balanced().

%% Round 1 edge: the worker's answer can arrive after the deadline message and before
%% the handler runs. The upstream is suspended past the deadline, the worker is
%% released (its result lands behind the timer message), then the upstream resumes: the
%% result is used, so the send is delivered and never counted as a timeout.
late_result_beats_the_deadline() ->
    application:set_env(yuzu_gw, upstream_rpc_timeout_ms, 100),
    block_workers(),
    fwd(agent(1), 1),
    {W, _} = entered(),
    barrier(),
    Up = whereis(yuzu_gw_upstream),
    ok = sys:suspend(Up),
    try
        %% 100 ms + the 2 s margin: the timer message arrives while suspended
        await(fun() -> mailbox_has(Up, fun({timeout, _, {guardian_deadline, _}}) -> true;
                                          (_) -> false end) end),
        release(W, acked()),
        await(fun() -> mailbox_has(Up, fun({guardian_result, _, _, _}) -> true;
                                          (_) -> false end) end)
    after
        ok = sys:resume(Up)
    end,
    await(fun() -> c(forward_delivered) =:= 1 end),
    barrier(),
    ?assertEqual(0, c(forward_retried, timeout)),
    ?assertEqual(1, calls()),
    ?assertEqual(0, held()),
    assert_balanced().

mailbox_has(Pid, Pred) ->
    {messages, Msgs} = process_info(Pid, messages),
    lists:any(Pred, Msgs).

unavailable_without_a_table() ->
    yuzu_gw_guardian_store:delete_table(),
    ok = yuzu_gw_upstream:forward_guardian_message(agent(1), frame(1)),
    ?assertEqual(1, c(forward_lost, unavailable)),
    ?assertEqual(0, c(forward_accepted)),
    ?assertEqual(0, calls()).

counters_balance_through_a_mixed_run() ->
    %% results of every kind over many agents; the balance holds at every sample
    %% (INVALID_ARGUMENT from two agents: each such report is lost{rejected})
    behave(fun(N, A, _F) ->
               case {A, N rem 5} of
                   {_, 0} -> {error, connection_refused};
                   {_, 1} -> {ok, #{acknowledged => false}, #{}};
                   {<<"agent-103">>, _} -> {error, {<<"3">>, <<"bad">>}, #{}};
                   {<<"agent-104">>, _} -> {error, {<<"3">>, <<"bad">>}, #{}};
                   _ -> acked()
               end
           end),
    Samples = lists:map(fun(Round) ->
                  [fwd(agent(Round * 100 + I), I) || I <- lists:seq(1, 20)],
                  barrier(),
                  S = balance(),
                  expedite(),
                  S
              end, lists:seq(1, 8)),
    [?assertEqual(A, B) || {A, B} <- Samples],
    await(fun() -> held() =:= 0 orelse (expedite() =:= ok andalso false) end),
    assert_balanced(),
    ?assertEqual(160, c(forward_accepted)),
    ?assert(c(forward_lost, rejected) > 0),
    ?assert(c(forward_retried) > 0).

%% One run that ends forwards every way the split distinguishes: delivered; returned
%% (ttl: entries admitted past the TTL); lost after acceptance (rejected: the server calls
%% the request wrong); and a refusal at admission (too_large), which is lost but never
%% accepted. The invariant accepted = delivered + held + returned + lost holds over the
%% reasons that follow acceptance, the refusal is outside it, and no reason is counted on
%% the other counter.
split_counters_balance_through_a_mixed_run() ->
    %% (INVALID_ARGUMENT from two agents only: see counters_balance_through_a_mixed_run/0)
    behave(fun(_N, A, _F) ->
               case A of
                   <<"agent-11">> -> {error, {<<"3">>, <<"bad">>}, #{}};
                   <<"agent-12">> -> {error, {<<"3">>, <<"bad">>}, #{}};
                   _              -> acked()
               end
           end),
    Old = erlang:monotonic_time(millisecond) - yuzu_gw_guardian_store:ttl_ms() - 1000,
    [begin
         {ok, S} = yuzu_gw_guardian_store:admit(agent(I), frame(I), Old),
         telemetry:execute([yuzu, gw, guardian, forward_accepted], #{count => 1}, #{}),
         gen_server:cast(yuzu_gw_upstream, {guardian_wake, S, agent(I)})
     end || I <- lists:seq(1, 4)],
    [fwd(agent(10 + (I rem 10)), I) || I <- lists:seq(1, 30)],
    Cap = yuzu_gw_guardian_store:max_payload_bytes(),
    Big = #{plugin => <<"__guard__">>, action => <<"event">>, payload => binary:copy(<<0>>, Cap + 1)},
    [ok = yuzu_gw_upstream:forward_guardian_message(agent(50), Big) || _ <- [1, 2]],
    await(fun() -> held() =:= 0 end),
    barrier(),
    assert_balanced(),
    Rejected = c(forward_lost, rejected),
    ?assert(Rejected > 0),
    ?assertEqual(34, c(forward_accepted)),
    ?assertEqual(34, c(forward_delivered) + c(forward_returned, ttl) + Rejected),
    ?assertEqual(4, c(forward_returned, ttl)),
    ?assertEqual(2, c(forward_lost, too_large)),
    %% each counter holds only its own reasons
    ?assertEqual(4, c(forward_returned)),
    ?assertEqual(Rejected + 2, c(forward_lost)),
    ?assertEqual(0, c(forward_lost, ttl)),
    ?assertEqual(0, c(forward_returned, rejected)).

%%%===================================================================
%%% Owed rows (#10803)
%%%===================================================================

%% A live session for each agent, as the registry's lookup_local_session/1 reads it. The
%% sessions are inert (they ignore the signals the tick casts), so a test that makes the
%% gate healthy may see its owed row `replayed' by the one-second tick: such a test reads
%% that the row exists, its rounds and its counters, not the row's state.
with_sessions(Agents, Fun) ->
    ok = yuzu_gw_test_registry:ensure(),
    Pids = [begin
                P = spawn(fun() -> receive stop -> ok end end),
                ok = yuzu_gw_registry:register_agent(A, P, <<"s-", A/binary>>, [], <<>>),
                P
            end || A <- Agents],
    try Fun()
    after
        [begin ok = yuzu_gw_registry:deregister_agent(A), P ! stop end
         || {A, P} <- lists:zip(Agents, Pids)]
    end.

owed(Agent) -> yuzu_gw_guardian_store:owed(Agent).

%% Every reason through the one helper: the counter it is on, and an owed row exactly for
%% the reasons the table says, for an agent with a session. The table is the oracle, and
%% the expected values are written out beside it so a changed row is a changed test.
give_up_follows_the_table() ->
    Expected = #{ttl => {returned, true}, attempts => {returned, true},
                 crashed => {returned, true}, queue_full => {returned, true},
                 bytes_full => {returned, true}, agent_full => {returned, true},
                 peer_full => {returned, true}, poison => {returned, true},
                 rejected => {lost, false},
                 too_large => {lost, false}, unavailable => {lost, false},
                 %% #10803: these two are never a caller's reason (an owing reason
                 %% becomes one when the agent keeps no copy), so given as one they simply count
                 no_custody => {lost, false}, no_custody_refused => {lost, false}},
    ?assertEqual(lists:sort(maps:keys(Expected)), lists:sort(yuzu_gw_guardian:reasons())),
    Agents = [agent(I) || I <- lists:seq(1, length(yuzu_gw_guardian:reasons()))],
    with_sessions(Agents, fun() ->
        [begin
             A = agent(I),
             {Counter, Owed} = maps:get(R, Expected),
             Other = case Counter of returned -> forward_lost; lost -> forward_returned end,
             ok = yuzu_gw_guardian:give_up(A, R),
             ?assertEqual(1, c(list_to_atom("forward_" ++ atom_to_list(Counter)), R)),
             ?assertEqual(0, c(Other, R)),
             ?assertEqual(Owed, owed(A) =/= none),
             ?assertEqual(#{counter => Counter, owed => Owed},
                          maps:with([counter, owed], yuzu_gw_guardian:disposition(R)))
         end || {I, R} <- lists:zip(lists:seq(1, length(yuzu_gw_guardian:reasons())), yuzu_gw_guardian:reasons())],
        %% the eight owing reasons: ttl, attempts, crashed, queue_full, bytes_full, agent_full,
        %% peer_full, poison
        ?assertEqual(8, length([R || {R, {_, true}} <- maps:to_list(Expected)])),
        ?assertEqual(8, yuzu_gw_guardian_store:owed_count())
    end).

%% FLIPPED (#10803, UP-15). The marker no longer asks the registry for a session:
%% an agent with none at that instant may be inside an owner restart (the registry has dropped
%% the session, the stream is alive, the agent will not resend), so it is marked all the same,
%% with the origin's session and peer. A row of an agent that never gets a session is ended by
%% the signal tick after 600 s (yuzu_gw_guardian_signal_tests). The name is the old one.
no_session_no_owed_row() ->
    with_sessions([agent(1)], fun() ->
        ok = yuzu_gw_guardian:give_up(agent(2), ttl),
        ?assertMatch(#{state := owed, gen := 1, session := undefined}, owed(agent(2))),
        ?assertEqual(1, c(forward_returned, ttl)),
        ok = yuzu_gw_guardian:give_up(agent(1), ttl, 1, #{session => <<"s-1">>, peer => <<"10.0.0.1">>,
                                                           from => upstream}),
        ?assertMatch(#{state := owed, gen := 1, session := <<"s-1">>, peer := <<"10.0.0.1">>},
                     owed(agent(1))),
        %% its process dies: the registry no longer has a live session for it, and the next
        %% give-up still raises the row (it is not deleted, and not skipped)
        [{_, Pid, _, _, _, _, _, _}] = ets:lookup(yuzu_gw_agents, agent(1)),
        exit(Pid, kill),
        await(fun() -> not is_process_alive(Pid) end),
        ok = yuzu_gw_guardian:give_up(agent(1), ttl, 1, #{session => <<"s-1">>, from => upstream}),
        ?assertMatch(#{state := owed, gen := 2, session := <<"s-1">>}, owed(agent(1)))
    end).

%% #10803 (decision 3; UP-25, CH-17 in old-agent mode). An agent that answered a gateway
%% signal with a failure keeps no copy of its reports (its row is `no_custody'), so what the
%% gateway gives up on afterwards is gone, not returned. The first give-up of every old-agent
%% session happens BEFORE the failure reply (it is what sends the first signal), and it stays
%% `returned' (the gateway did not know yet). Exactly one counter moves per give-up. The row, and
%% the hold it holds, are left alone. A give-up of another session's entry from the upstream
%% process is still the newer session's to resend (returned, row untouched). The reasons that never
%% owe (rejected, too_large, unavailable) are as they were.
no_custody_give_ups_are_lost() ->
    Up = fun(S) -> #{session => S, peer => <<"p">>, from => upstream} end,
    with_sessions([agent(1)], fun() ->
        A = agent(1),
        %% before the failure reply: returned, the row is made
        ok = yuzu_gw_guardian:give_up(A, ttl, 1, Up(<<"s-A">>)),
        ?assertEqual(1, c(forward_returned, ttl)),
        {ok, _} = yuzu_gw_guardian_store:no_custody(A),
        Row = owed(A),
        ?assertMatch(#{state := no_custody, session := <<"s-A">>, gen := 1}, Row),
        %% after it: after acceptance
        [ok = yuzu_gw_guardian:give_up(A, R, 1, Up(<<"s-A">>))
         || R <- [ttl, attempts, crashed, poison]],
        ?assertEqual(4, c(forward_lost, no_custody)),
        %% at admission, from the session itself
        [ok = yuzu_gw_guardian:give_up(A, R, 1, (Up(<<"s-A">>))#{from => session})
         || R <- [queue_full, bytes_full, agent_full, peer_full]],
        ?assertEqual(4, c(forward_lost, no_custody_refused)),
        %% a count of several is several
        ok = yuzu_gw_guardian:give_up(A, ttl, 3, Up(<<"s-A">>)),
        ?assertEqual(7, c(forward_lost, no_custody)),
        %% exactly one counter: returned did not move
        ?assertEqual(1, c(forward_returned)),
        ?assertEqual(1, c(forward_returned, ttl)),
        ?assertEqual(11, c(forward_lost)),
        %% the row is as it was: not raised, no hold made
        ?assertEqual(Row, owed(A)),
        %% reasons that never owe
        ok = yuzu_gw_guardian:give_up(A, rejected, 1, Up(<<"s-A">>)),
        ok = yuzu_gw_guardian:give_up(A, too_large, 1, Up(<<"s-A">>)),
        ok = yuzu_gw_guardian:give_up(A, unavailable, 1, Up(<<"s-A">>)),
        ?assertEqual([1, 1, 1], [c(forward_lost, R) || R <- [rejected, too_large, unavailable]]),
        ?assertEqual(Row, owed(A)),
        %% an entry of ANOTHER session, given up by the upstream process: the newer session
        %% resent it, so it is returned and the row is not this give-up's to change
        ok = yuzu_gw_guardian:give_up(A, ttl, 1, Up(<<"s-B">>)),
        ?assertEqual(2, c(forward_returned, ttl)),
        ?assertEqual(7, c(forward_lost, no_custody)),
        ?assertEqual(Row, owed(A)),
        %% another agent, with no custody row, is returned as before
        ok = yuzu_gw_guardian:give_up(agent(2), ttl, 1, Up(<<"s-C">>)),
        ?assertEqual(3, c(forward_returned, ttl)),
        ?assertEqual(7, c(forward_lost, no_custody))
    end).

%% The same through the upstream process: an entry of an agent that keeps no copy expires, and it
%% is lost{no_custody}, once, with the balance intact (a no_custody end is an after-acceptance
%% end, like every other).
no_custody_ttl_end_balances() ->
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), 0),
    {ok, _} = yuzu_gw_guardian_store:no_custody(agent(1)),
    Old = erlang:monotonic_time(millisecond) - yuzu_gw_guardian_store:ttl_ms() - 1000,
    {ok, Seq} = yuzu_gw_guardian_store:admit(agent(1), frame(1), Old),
    telemetry:execute([yuzu, gw, guardian, forward_accepted], #{count => 1}, #{}),
    gen_server:cast(yuzu_gw_upstream, {guardian_wake, Seq, agent(1)}),
    await(fun() -> c(forward_lost, no_custody) =:= 1 end),
    barrier(),
    ?assertEqual(0, c(forward_returned)),
    ?assertEqual(0, held()),
    assert_balanced(),
    ?assertMatch(#{state := no_custody, gen := 1}, owed(agent(1))).

%% Rows 1 and 1a of the plan: a give-up of an entry of the row's own session raises the row; an
%% entry of ANOTHER session, given up by the upstream process while the registry names a live
%% session that is not the entry's, leaves the row (it is counted returned all the same: the live
%% session's replay covers it); the same holds for the refusal at admission of a session the
%% registry does not name (COD-04: it may be one a newer session superseded), while the refusal of the
%% session the registry names replaces the row of an older session by one of its own
%% (yuzu_gw_agent_tests). Where the registry names NO session (an owner mid-restart, UP-15) the row is kept
%% owed for whichever session returns (it takes no session), so that no session's stale clause can
%% delete it with nothing owed (yuzu_gw_agent_tests, R3).
give_up_names_the_session_of_the_entry() ->
    ok = yuzu_gw_test_registry:ensure(),
    Up = fun(S) -> #{session => S, peer => <<"p">>, from => upstream} end,
    Live = spawn(fun() -> receive stop -> ok end end),
    ok = yuzu_gw_registry:register_agent(agent(1), Live, <<"s-A">>, [], <<>>),
    try
        ok = yuzu_gw_guardian:give_up(agent(1), ttl, 1, Up(<<"s-A">>)),
        ?assertMatch(#{session := <<"s-A">>, gen := 1}, owed(agent(1))),
        ok = yuzu_gw_guardian:give_up(agent(1), ttl, 1, Up(<<"s-A">>)),
        ?assertMatch(#{session := <<"s-A">>, gen := 2}, owed(agent(1))),
        Before = owed(agent(1)),
        ok = yuzu_gw_guardian:give_up(agent(1), ttl, 1, Up(<<"s-B">>)),
        ?assertEqual(Before, owed(agent(1))),
        ?assertEqual(3, c(forward_returned, ttl)),
        ok = yuzu_gw_guardian:give_up(agent(1), agent_full, 1, #{session => <<"s-B">>, peer => <<"q">>,
                                                                 from => session}),
        ?assertEqual(Before, owed(agent(1))),
        ?assertEqual(1, c(forward_returned, agent_full)),
        %% an entry that names no session (admitted without one) matches any row
        ok = yuzu_gw_guardian:give_up(agent(1), ttl),
        ?assertMatch(#{session := <<"s-A">>, gen := 3}, owed(agent(1)))
    after
        ok = yuzu_gw_registry:deregister_agent(agent(1)),
        Live ! stop
    end,
    %% (deregister is a cast: wait until the registry no longer names the session)
    ok = wait_until(fun() -> yuzu_gw_registry:lookup_local_session(agent(1)) =:= error end),
    %% the registry names no session: it cannot say which session is the older, so the row is kept
    %% owed for whichever returns (no session, one report more on it)
    ok = yuzu_gw_guardian:give_up(agent(1), ttl, 1, Up(<<"s-C">>)),
    ?assertMatch(#{session := undefined, gen := 4, state := owed}, owed(agent(1))).

%% The entry carries the session and peer its session stamped at admission, and the upstream
%% process's give-up of it (here a TTL at dequeue) marks the row with them.
the_entry_carries_its_sessions_origin() ->
    block_workers(),
    restart_upstream([]),
    Origin = #{session => <<"s-entry">>, peer => <<"10.1.2.3">>},
    ok = yuzu_gw_upstream:forward_guardian_message(agent(1), frame(1), Origin),
    [#{session := <<"s-entry">>, peer := <<"10.1.2.3">>, seq := Seq}] = yuzu_gw_guardian_store:scan(),
    ?assertEqual({ok, Origin}, yuzu_gw_guardian_store:origin(Seq)),
    ok = yuzu_gw_upstream:forward_guardian_message(agent(2), frame(2)),
    [_, #{session := undefined, peer := undefined, seq := Seq2}] = yuzu_gw_guardian_store:scan(),
    ?assertEqual({ok, #{session => undefined, peer => undefined}}, yuzu_gw_guardian_store:origin(Seq2)),
    %% an entry that expires is given up with its own session, whoever the registry names
    Ttl = yuzu_gw_guardian_store:ttl_ms(),
    Old = erlang:monotonic_time(millisecond) - Ttl - 1000,
    {ok, S} = yuzu_gw_guardian_store:admit(agent(3), frame(3), Origin#{session := <<"s-old">>}, Old),
    telemetry:execute([yuzu, gw, guardian, forward_accepted], #{count => 1}, #{}),
    gen_server:cast(yuzu_gw_upstream, {guardian_wake, S, agent(3)}),
    release_blocked(),
    await(fun() -> c(forward_returned, ttl) >= 1 end),
    ?assertMatch(#{state := owed, session := <<"s-old">>, peer := <<"10.1.2.3">>}, owed(agent(3))),
    %% the expiry sweep (an entry no wake-up has reached) deletes the entry first and still
    %% gives it up with the session it was stamped with
    {ok, _} = yuzu_gw_guardian_store:admit(agent(4), frame(4), Origin#{session := <<"s-sweep">>}, Old),
    yuzu_gw_upstream ! guardian_tick,
    barrier(),
    await(fun() -> owed(agent(4)) =/= none end),
    ?assertMatch(#{state := owed, session := <<"s-sweep">>, peer := <<"10.1.2.3">>}, owed(agent(4))).

%% The give-up at admission is made by the agent's own session process through the real
%% forward_guardian_message/2: the refusals the agent can be asked to send again mark it,
%% a report over the cap does not.
owed_at_the_admission_site() ->
    with_sessions([agent(1), agent(2), agent(3), agent(4)], fun() ->
        block_workers(),
        restart_upstream([]),
        yuzu_gw_guardian_store:delete_table(),
        application:set_env(yuzu_gw, guardian_hold_max_per_agent, 16),
        ok = ensure_small_cap_table(),
        [fwd(agent(1), N) || N <- lists:seq(1, 16)],
        ?assertEqual(none, owed(agent(1))),
        fwd(agent(1), 17),
        ?assertEqual(1, c(forward_returned, agent_full)),
        ?assertMatch(#{state := _, rounds := 0}, owed(agent(1))),
        %% too large: lost, never owed
        Big = #{plugin => <<"__guard__">>, action => <<"event">>,
                payload => binary:copy(<<0>>, yuzu_gw_guardian_store:max_payload_bytes() + 1)},
        ok = yuzu_gw_upstream:forward_guardian_message(agent(2), Big),
        ?assertEqual(1, c(forward_lost, too_large)),
        ?assertEqual(none, owed(agent(2))),
        %% every wake-up is handled before the table goes (see refusals_are_lost_not_accepted/0)
        barrier(),
        %% the byte budget
        yuzu_gw_guardian_store:delete_table(),
        application:set_env(yuzu_gw, guardian_hold_max_bytes, 1048576),
        ok = yuzu_gw_guardian_store:ensure_table(fun() -> undefined end,
                                                 #{min_max_bytes => 1048576,
                                                   max_frame_bytes => 1048576}),
        Hog = #{plugin => <<"__guard__">>, payload => <<1>>, output => binary:copy(<<0>>, 900000)},
        ok = yuzu_gw_upstream:forward_guardian_message(agent(3), Hog),
        ok = yuzu_gw_upstream:forward_guardian_message(agent(4), Hog),
        ?assertEqual(1, c(forward_returned, bytes_full)),
        ?assertEqual(none, owed(agent(3))),
        ?assertMatch(#{state := _}, owed(agent(4))),
        barrier(),
        %% the entry count
        yuzu_gw_guardian_store:delete_table(),
        application:set_env(yuzu_gw, guardian_hold_max, 1000),
        ok = yuzu_gw_guardian_store:ensure_table(),
        [yuzu_gw_upstream:forward_guardian_message(agent(100 + I), frame(I))
         || I <- lists:seq(1, 1000)],
        ok = yuzu_gw_upstream:forward_guardian_message(agent(2), frame(1)),
        ?assertEqual(1, c(forward_returned, queue_full)),
        ?assertMatch(#{state := _}, owed(agent(2))),
        barrier(),
        release_blocked()
    end).

%% guardian_lost/4: a ttl at dequeue and a crashed are returned and owed; a rejected is lost
%% and is not.
owed_at_the_retire_site() ->
    with_sessions([agent(1), agent(2), agent(3)], fun() ->
        Ttl = yuzu_gw_guardian_store:ttl_ms(),
        Old = erlang:monotonic_time(millisecond) - Ttl - 1000,
        {ok, S} = yuzu_gw_guardian_store:admit(agent(1), frame(1), Old),
        telemetry:execute([yuzu, gw, guardian, forward_accepted], #{count => 1}, #{}),
        gen_server:cast(yuzu_gw_upstream, {guardian_wake, S, agent(1)}),
        await(fun() -> c(forward_returned, ttl) =:= 1 end),
        ?assertMatch(#{state := _}, owed(agent(1))),
        behave(fun(_, A, _) ->
                   case A of
                       <<"agent-2">> -> exit(self(), kill), acked();
                       _             -> {error, {<<"3">>, <<"bad request">>}, #{}}
                   end
               end),
        fwd(agent(2), 2),
        await(fun() -> c(forward_retried, crashed) =:= 1 end),
        expedite(),
        await(fun() -> c(forward_returned, crashed) =:= 1 end),
        ?assertMatch(#{state := _}, owed(agent(2))),
        fwd(agent(3), 3),
        await(fun() -> c(forward_lost, rejected) =:= 1 end),
        barrier(),
        ?assertEqual(none, owed(agent(3))),
        ?assertEqual(2, yuzu_gw_guardian_store:owed_count())
    end).

%% Eight counted tries of one poison frame while another agent delivers: returned as
%% attempts, and the agent is owed.
owed_after_attempts() ->
    with_sessions([<<"agent-poison">>], fun() ->
        fwd(agent(0), 0),
        await(fun() -> c(forward_delivered) =:= 1 end),
        behave(fun(_N, A, _F) ->
                   case A of
                       <<"agent-poison">> -> {ok, #{acknowledged => false}, #{}};
                       _ -> acked()
                   end
               end),
        fwd(<<"agent-poison">>, 99),
        [begin
             await(fun() -> c(forward_retried, unacknowledged) >= I end),
             expedite()
         end || I <- lists:seq(1, ?ANSWERED_LIMIT - 1)],
        ?assertEqual(none, owed(<<"agent-poison">>)),
        await(fun() -> c(forward_returned, attempts) =:= 1 end),
        ?assertMatch(#{state := _, rounds := 0}, owed(<<"agent-poison">>))
    end).

%% FLIPPED (#10803). Eight charged tries, one other agent delivering between every try:
%% the poison decision, which is returned and owed (the gateway's inference is no loss: the
%% agent's copy comes back by replay).
lone_poison_among_delivering_ends_as_poison() ->
    with_sessions([<<"agent-poison">>], fun() ->
        fwd(agent(0), 0),
        await(fun() -> c(forward_delivered) =:= 1 end),
        behave(fun(_N, A, _F) ->
                   case A of
                       <<"agent-poison">> -> timeout_answer();
                       _ -> acked()
                   end
               end),
        fwd(<<"agent-poison">>, 99),
        [begin
             await(fun() -> c(forward_retried, timeout) >= I end),
             fwd(agent(100 + I), I),
             await(fun() -> c(forward_delivered) =:= 1 + I end),
             expedite()
         end || I <- lists:seq(1, ?ANSWERED_LIMIT - 1)],
        await(fun() -> c(forward_returned, poison) =:= 1 end),
        await(fun() -> held() =:= 0 end),
        ?assertEqual(0, c(forward_returned, attempts)),
        ?assertEqual(0, c(forward_lost)),
        ?assertMatch(#{state := _}, owed(<<"agent-poison">>)),
        assert_balanced()
    end).

%% Only a registration succeeds and no forward is ever delivered: every charged try
%% is weak (the only failing agent), so it is returned as attempts and the agent owed.
quiet_gateway_poison_is_owed() ->
    with_sessions([<<"agent-poison">>], fun() ->
        high_threshold(),
        other(fun() -> {ok, #{acknowledged => true}, #{}} end),
        {ok, _} = yuzu_gw_upstream:proxy_register(#{info => #{}}),
        barrier(),
        behave(fun(_N, _A, _F) -> timeout_answer() end),
        fwd(<<"agent-poison">>, 99),
        [begin
             await(fun() -> c(forward_retried, timeout) >= I end),
             expedite()
         end || I <- lists:seq(1, ?ANSWERED_LIMIT - 1)],
        await(fun() -> c(forward_returned, attempts) =:= 1 end),
        ?assertEqual(0, c(forward_lost, poison)),
        ?assertEqual(0, c(forward_delivered)),
        ?assertMatch(#{state := _}, owed(<<"agent-poison">>)),
        await(fun() -> held() =:= 0 end),
        assert_balanced()
    end).

%% No delivery between the first and the second charged try (that try is weak), the
%% others deliver from then on (the later tries are strong): one weak try is enough
%% to return the report as attempts and owe the agent.
one_weak_try_makes_it_attempts() ->
    with_sessions([<<"agent-poison">>], fun() ->
        fwd(agent(0), 0),
        await(fun() -> c(forward_delivered) =:= 1 end),
        behave(fun(_N, A, _F) ->
                   case A of
                       <<"agent-poison">> -> timeout_answer();
                       _ -> acked()
                   end
               end),
        fwd(<<"agent-poison">>, 99),
        await(fun() -> c(forward_retried, timeout) >= 1 end),
        expedite(),
        [begin
             await(fun() -> c(forward_retried, timeout) >= I end),
             fwd(agent(100 + I), I),
             await(fun() -> c(forward_delivered) =:= I end),
             expedite()
         end || I <- lists:seq(2, ?ANSWERED_LIMIT - 1)],
        await(fun() -> c(forward_returned, attempts) =:= 1 end),
        ?assertEqual(0, c(forward_lost, poison)),
        ?assertMatch(#{state := _}, owed(<<"agent-poison">>)),
        await(fun() -> held() =:= 0 end),
        assert_balanced()
    end).

owed_at_the_sweep_site() ->
    with_sessions([agent(1), agent(2)], fun() ->
        trip_open(),
        Ttl = yuzu_gw_guardian_store:ttl_ms(),
        Old = erlang:monotonic_time(millisecond) - Ttl - 1000,
        [begin
             {ok, S} = yuzu_gw_guardian_store:admit(agent(I), frame(I), Old),
             telemetry:execute([yuzu, gw, guardian, forward_accepted], #{count => 1}, #{}),
             gen_server:cast(yuzu_gw_upstream, {guardian_wake, S, agent(I)})
         end || I <- [1, 2]],
        barrier(),
        yuzu_gw_upstream ! guardian_tick,
        await(fun() -> c(forward_returned, ttl) =:= 2 end),
        ?assertMatch(#{state := _}, owed(agent(1))),
        ?assertMatch(#{state := _}, owed(agent(2)))
    end).

owed_at_the_recovery_site() ->
    with_sessions([agent(1)], fun() ->
        restart_upstream([{guardian_forward_max_inflight, 4}]),
        block_workers(),
        fwd(agent(1), 1),
        _ = entered(),
        exit(whereis(yuzu_gw_upstream), kill),
        await(fun() -> whereis(yuzu_gw_upstream) =:= undefined end),
        start_upstream(),
        _ = entered(),
        ?assertEqual(none, owed(agent(1))),
        exit(whereis(yuzu_gw_upstream), kill),
        await(fun() -> whereis(yuzu_gw_upstream) =:= undefined end),
        start_upstream(),
        await(fun() -> c(forward_returned, crashed) =:= 1 end),
        ?assertMatch(#{state := _}, owed(agent(1))),
        release_blocked()
    end).

%% K3 (COD-01, adversarial review of 47820727de): the two retirement paths that are not
%% guardian_lost/4, the TTL sweep and the crash-limit arm of the restart recovery, used to
%% delete the entry BEFORE they gave it up, so a kill between the two calls took the report
%% out of the table with no count and no owed row: accepted = delivered + held + returned +
%% lost no longer held. The give-up now comes first, as in guardian_lost/4, and the restart
%% finds a row that survived the kill and gives it up again, so a kill can double-count one
%% report (an over-count, never a loss). Each test kills the process at one boundary of the
%% pair and reads the table and the counters at the instant of the death: the report must be
%% in the table or counted, and after the restart it must be gone and counted once or twice.
ttl_retire_killed_at(Boundary) ->
    trip_open(),
    Old = erlang:monotonic_time(millisecond) - yuzu_gw_guardian_store:ttl_ms() - 1000,
    {ok, Seq} = yuzu_gw_guardian_store:admit(agent(1), frame(1), Old),
    telemetry:execute([yuzu, gw, guardian, forward_accepted], #{count => 1}, #{}),
    gen_server:cast(yuzu_gw_upstream, {guardian_wake, Seq, agent(1)}),
    barrier(),
    ?assertEqual(1, held()),
    Up = whereis(yuzu_gw_upstream),
    Mon = erlang:monitor(process, Up),
    install_kill(Boundary),
    try
        yuzu_gw_upstream ! guardian_tick,
        receive {'DOWN', Mon, process, Up, killed} -> ok
        after 10000 -> erlang:error(upstream_not_killed)
        end
    after
        remove_kill()
    end,
    assert_kill_state(Boundary, Seq),
    start_upstream(),
    await(fun() -> held() =:= 0 end),
    Given = given_up(),
    ?assert(Given >= 1 andalso Given =< 2).

recovery_retire_killed_at(Boundary) ->
    stop_upstream(),
    {ok, Seq} = yuzu_gw_guardian_store:admit(agent(1), frame(1),
                                             erlang:monotonic_time(millisecond)),
    telemetry:execute([yuzu, gw, guardian, forward_accepted], #{count => 1}, #{}),
    ok = yuzu_gw_guardian_store:release(Seq, 1),
    {ok, _} = yuzu_gw_guardian_store:take(Seq),
    ?assertMatch([#{attempts := 1, in_flight := true}], yuzu_gw_guardian_store:scan_index()),
    install_kill(Boundary),
    Test = self(),
    try
        Starter = spawn(fun() ->
                            process_flag(trap_exit, true),
                            Test ! {started, self(), (catch yuzu_gw_upstream:start_link())}
                        end),
        receive {started, Starter, _} -> ok after 10000 -> erlang:error(starter_timeout) end,
        await(fun() -> whereis(yuzu_gw_upstream) =:= undefined end)
    after
        remove_kill()
    end,
    assert_kill_state(Boundary, Seq),
    start_upstream(),
    await(fun() -> held() =:= 0 end),
    Given = given_up(),
    ?assert(Given >= 1 andalso Given =< 2).

%% What the table and the counters say at the moment of the kill.
assert_kill_state(Boundary, Seq) ->
    Present = lists:any(fun(#{seq := S}) -> S =:= Seq end, yuzu_gw_guardian_store:scan_index()),
    Given = given_up(),
    case Boundary of
        %% before the first of the two calls: whichever is first has not run, so the report
        %% is in the table (the broken order had already deleted it, with no count)
        giveup_enter -> ?assert(Present orelse Given >= 1);
        %% between the two: given up, still in the table
        delete_enter -> ?assertEqual({true, 1}, {Present, Given});
        %% after both
        delete_exit  -> ?assertEqual({false, 1}, {Present, Given})
    end.

%% Kill the calling process once, at a boundary of the give-up and the delete. The wrapper
%% runs in the process that makes the call (meck evaluates the expectation in the caller).
install_kill(Boundary) ->
    Once = atomics:new(1, []),
    Kill = fun() ->
               case atomics:add_get(Once, 1, 1) of
                   1 -> exit(self(), kill), receive never -> ok end;
                   _ -> ok
               end
           end,
    meck:new(yuzu_gw_guardian_store, [passthrough, no_link]),
    meck:new(yuzu_gw_guardian, [passthrough, no_link]),
    case Boundary of
        giveup_enter ->
            meck:expect(yuzu_gw_guardian, give_up,
                        fun(A, R, N, O) -> Kill(), meck:passthrough([A, R, N, O]) end);
        delete_enter ->
            meck:expect(yuzu_gw_guardian_store, delete,
                        fun(S) -> Kill(), meck:passthrough([S]) end);
        delete_exit ->
            meck:expect(yuzu_gw_guardian_store, delete,
                        fun(S) -> Res = meck:passthrough([S]), Kill(), Res end)
    end,
    ok.

remove_kill() ->
    catch meck:unload(yuzu_gw_guardian),
    catch meck:unload(yuzu_gw_guardian_store),
    ok.

%% #10803 (sec-4, erl-5). A restarted upstream process indexes what it finds in the hold
%% table by its sequence number, agent, attempts, in-flight flag, session and peer: it never needs a
%% frame, and scan/0 copies every held frame to the process heap (1.3 s of one process at 240,000
%% entries). The rebuild reads scan_index/0, which projects those fields inside the table. Three
%% entries (one of them in flight at the kill) are indexed again, in admission order, and no
%% scan/0 call is made.
recovery_reads_no_frame_body() ->
    block_workers(),
    restart_upstream([]),
    [ok = yuzu_gw_upstream:forward_guardian_message(agent(I), frame(I),
                                                    #{session => <<"s">>, peer => <<"10.0.0.1">>})
     || I <- [1, 2, 3]],
    _ = entered(),
    exit(whereis(yuzu_gw_upstream), kill),
    await(fun() -> whereis(yuzu_gw_upstream) =:= undefined end),
    meck:new(yuzu_gw_guardian_store, [passthrough, no_link]),
    try
        start_upstream(),
        await(fun() -> c(forward_recovered) =:= 3 end),
        ?assertEqual(0, meck:num_calls(yuzu_gw_guardian_store, scan, '_')),
        ?assertEqual(3, held())
    after
        meck:unload(yuzu_gw_guardian_store),
        release_blocked()
    end.

%% CH-22 through the real admission site (#10803). The peer an entry is bucketed by
%% is the one the SESSION stamps in its origin, never a field of the frame: a frame that names
%% another address changes nothing. 64 ids at one address send 14 frames each into a hold of 1000
%% entries (peer share 768): 768 are held, the other 128 are returned as `peer_full' and their
%% agents owed, none lost; an agent at a different address is still admitted.
ch22_a_peer_share_through_the_session_origin() ->
    block_workers(),
    restart_upstream([]),
    yuzu_gw_guardian_store:delete_table(),
    application:set_env(yuzu_gw, guardian_hold_max, 1000),
    ok = ensure_small_cap_table(),
    Hogs = [<<"hog-", (integer_to_binary(I))/binary>> || I <- lists:seq(1, 64)],
    Origin = fun(Addr) -> #{session => <<"s">>, peer => Addr} end,
    Frame = fun(N, Claim) -> #{plugin => <<"__guard__">>, action => <<"event">>,
                               payload => <<N:32>>, peer => Claim, gateway_observed_peer => Claim} end,
    [ok = yuzu_gw_upstream:forward_guardian_message(H, Frame(N, <<"203.0.113.77">>),
                                                    Origin(<<"198.51.100.9">>))
     || N <- lists:seq(1, 14), H <- Hogs],
    ?assertEqual(768, c(forward_accepted)),
    ?assertEqual(128, c(forward_returned, peer_full)),
    ?assertEqual(0, c(forward_lost)),
    ?assertEqual(768, yuzu_gw_guardian_store:peer_count(
                        yuzu_gw_guardian_store:peer_key(<<"198.51.100.9">>))),
    %% the claimed address in the frame bucketed nothing
    ?assertEqual(0, yuzu_gw_guardian_store:peer_count(
                      yuzu_gw_guardian_store:peer_key(<<"203.0.113.77">>))),
    Refused = [H || H <- Hogs, owed(H) =/= none],
    ?assert(length(Refused) >= 1),
    %% an honest agent at another address is admitted
    ok = yuzu_gw_upstream:forward_guardian_message(<<"honest">>, Frame(1, <<>>),
                                                   Origin(<<"203.0.113.1">>)),
    ?assertEqual(769, c(forward_accepted)),
    ?assertEqual(none, owed(<<"honest">>)),
    assert_balanced().

%% FLIPPED (#10803, UP-18): the row survives a replay that did not settle the agent, and
%% a delivery from the agent no longer starts its backoff again. The reset let a partial admission
%% (a frame of the agent got through in every round) pin the backoff at its first step. The
%% `rounds' of an unclean round stay, whatever the agent delivers afterwards.
a_delivery_does_not_reset_the_owed_rounds() ->
    Now = erlang:monotonic_time(millisecond),
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), Now),
    {ok, _} = yuzu_gw_guardian_store:ask(agent(1), <<"gwg-test-ask">>, Now),
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), Now + 1),
    %% the round ends after that give-up: not clean, so the backoff starts
    {ok, _} = yuzu_gw_guardian_store:done(agent(1), <<"gwg-test-ask">>, Now + 2, <<"gwg-h">>),
    ?assertMatch(#{rounds := 1}, owed(agent(1))),
    #{not_before_ms := NotBefore} = owed(agent(1)),
    fwd(agent(1), 1),
    await(fun() -> c(forward_delivered) =:= 1 end),
    ?assertMatch(#{rounds := 1, state := owed, not_before_ms := NotBefore}, owed(agent(1))),
    %% an agent with no row gets none by delivering
    fwd(agent(2), 2),
    await(fun() -> c(forward_delivered) =:= 2 end),
    ?assertEqual(none, owed(agent(2))).

%% The per-agent bound the tests lower to 16 (the valid range starts at 384, #10803; the
%% test seam of ensure_table/2 lowers its minimum, as it does the byte budget's).
ensure_small_cap_table() ->
    yuzu_gw_guardian_store:ensure_table(fun() -> undefined end, #{min_max_per_agent => 16}).

the_tick_sweeps_owed_rows_and_reports_the_gauges() ->
    %% (#10803: only a settled row is swept.) sessions for the agents: the signal tick clears the row of an agent with none
    with_sessions([agent(1), agent(2), agent(3)], fun the_tick_sweeps_owed_rows_and_reports_the_gauges_1/0).

the_tick_sweeps_owed_rows_and_reports_the_gauges_1() ->
    Now = erlang:monotonic_time(millisecond),
    Day = 24 * 3600 * 1000,
    ok = yuzu_gw_guardian_store:mark_owed(agent(1), Now - Day),
    {ok, _} = yuzu_gw_guardian_store:ask(agent(1), <<"gwg-test-ask">>, Now - Day),
    {ok, #{state := settled}} = yuzu_gw_guardian_store:done(agent(1), <<"gwg-test-ask">>,
                                                            Now - Day + 1000, <<"gwg-h">>),
    ok = yuzu_gw_guardian_store:mark_owed(agent(2), Now - 5000),
    Test = self(),
    Id = {?MODULE, owed_gauges, erlang:unique_integer([positive])},
    ok = telemetry:attach(Id, [yuzu, gw, guardian, owed],
                          fun(_, M, _, _) -> Test ! {owed, M} end, undefined),
    try
        %% a tick sweeps at once when no sweep has run, and again only 30 s after it
        up_set(gowed_swept_ms, undefined),
        yuzu_gw_upstream ! guardian_tick,
        barrier(),
        ?assertEqual(none, owed(agent(1))),
        ?assertMatch(#{state := owed}, owed(agent(2))),
        ok = yuzu_gw_guardian_store:mark_owed(agent(3), Now - Day),
        {ok, _} = yuzu_gw_guardian_store:ask(agent(3), <<"gwg-test-ask">>, Now - Day),
        {ok, #{state := settled}} = yuzu_gw_guardian_store:done(agent(3), <<"gwg-test-ask">>,
                                                                Now - Day + 1000, <<"gwg-h">>),
        yuzu_gw_upstream ! guardian_tick,
        barrier(),
        %% the sweep only runs every 30 s: a settled row stays until it does
        ?assertMatch(#{state := settled}, owed(agent(3))),
        up_set(gowed_swept_ms, erlang:monotonic_time(millisecond) - 30000),
        yuzu_gw_upstream ! guardian_tick,
        barrier(),
        ?assertEqual(none, owed(agent(3))),
        %% the gauges: one owed agent, about 5 s old (read from the last event)
        Last = lists:last([M || {owed, M} <- drain_owed_events()]),
        ?assertMatch(#{agents := 1, oldest_age_seconds := Age, unanswered := 0, no_custody := 0}
                         when Age >= 5.0 andalso Age < 20.0,
                     Last)
    after
        telemetry:detach(Id)
    end.

%%%===================================================================
%%% The signal gate and the wake-up (#10803), through the real upstream process
%%%===================================================================

%% Sessions that hand the signals they are cast to the test: {sig, Agent, Signal, Resent}.
with_spy_sessions(Agents, Fun) ->
    ok = yuzu_gw_test_registry:ensure(),
    Test = self(),
    Pids = [begin
                P = spawn(fun() -> spy_loop(Test, A) end),
                ok = yuzu_gw_registry:register_agent(A, P, <<"s-", A/binary>>, [], <<>>),
                P
            end || A <- Agents],
    try Fun()
    after
        [begin ok = yuzu_gw_registry:deregister_agent(A), P ! stop end
         || {A, P} <- lists:zip(Agents, Pids)]
    end.

spy_loop(Test, Agent) ->
    receive
        {'$gen_cast', {guardian_signal, Signal, _Id, Resent, _RowSession}} ->
            Test ! {sig, Agent, Signal, Resent},
            spy_loop(Test, Agent);
        stop ->
            ok
    end.

%% The signals sent so far, as {Agent, Signal, Resent}, once the process has handled a tick.
tick_signals() ->
    yuzu_gw_upstream ! guardian_tick,
    barrier(),
    timer:sleep(30),
    drain_signals().

drain_signals() ->
    receive {sig, A, S, R} -> [{A, S, R} | drain_signals()] after 0 -> [] end.

now_ms() -> erlang:monotonic_time(millisecond).

%% qe2-1 (g3-qe): the mutant max(Own, Beat) -> Own survived the whole module. A node whose only
%% recent success is the heartbeat flush (the buffer's stamp in the hold table, which cannot reach
%% this process's state) must still replay, and so must one whose only success is its own. Three
%% shapes of stale, because each term of the case is its own clause: own stale + beat fresh,
%% own fresh + beat stale, own absent + beat fresh; and both stale gives a hold only.
the_last_ok_is_the_later_of_the_two_stamps() ->
    with_spy_sessions([agent(1)], fun() ->
        Stale = fun() -> now_ms() - 31000 end,
        %% a fresh table each time: the buffer's stamp only ever moves forward
        Case = fun(Own, Beat) ->
                   stop_upstream(),
                   yuzu_gw_guardian_store:delete_table(),
                   ok = yuzu_gw_guardian_store:ensure_table(fun() -> undefined end),
                   start_upstream(),
                   ok = yuzu_gw_guardian_store:mark_owed(agent(1), now_ms() - 5000),
                   up_set(glast_ok_ms, Own),
                   ok = yuzu_gw_guardian_store:note_upstream_ok(Beat),
                   [S || {_, S, _} <- tick_signals()]
               end,
        ?assertEqual([replay], Case(Stale(), now_ms())),
        ?assertEqual([replay], Case(now_ms(), Stale())),
        ?assertEqual([replay], Case(undefined, now_ms())),
        ?assertEqual([hold], Case(Stale(), Stale())),
        ?assertEqual([hold], Case(undefined, Stale()))
    end).

the_replay_gate() ->
    with_spy_sessions([agent(1), agent(2)], fun() ->
        Fresh = fun() ->
                    _ = yuzu_gw_guardian_store:delete_owed(owed(agent(1))),
                    ok = yuzu_gw_guardian_store:mark_owed(agent(1), now_ms() - 5000)
                end,
        Healthy = fun() -> up_set(glast_ok_ms, now_ms()) end,
        %% nothing has succeeded yet: the gate is shut, the agent is held
        Fresh(),
        ?assertEqual([{agent(1), hold, false}], tick_signals()),
        ?assertEqual(owed, owed_state(agent(1))),
        %% a success in the last 30 s opens it
        Healthy(),
        ?assertEqual([{agent(1), replay, false}], tick_signals()),
        ?assertEqual(asked, owed_state(agent(1))),
        %% each way of being shut: held, never replayed
        Shut = [{"a success 31 s ago", fun() -> up_set(glast_ok_ms, now_ms() - 31000) end},
                {"an open breaker", fun() -> Healthy(), up_set(cb_state, open) end},
                {"a half_open breaker", fun() -> Healthy(), up_set(cb_state, half_open) end},
                {"a process that is stopping", fun() -> Healthy(), up_set(mode, stopping) end}],
        [begin
             Fresh(),
             restart_upstream([]),
             Why(),
             Signals = tick_signals(),
             ?assertEqual({Name, [{agent(1), hold, false}]}, {Name, Signals}),
             ?assertEqual({Name, owed}, {Name, owed_state(agent(1))})
         end || {Name, Why} <- Shut],
        %% FLIPPED (#10803): the only failing agent is that agent's own fault, not
        %% the node's: the gate stays open
        Fresh(),
        restart_upstream([]),
        Healthy(),
        up_set(gfirst, #{1 => {agent(9), now_ms()}}),
        ?assertEqual([{agent(1), replay, false}], tick_signals()),
        %% another agent's delivery after a head's first failure makes that head its own as well
        Fresh(),
        restart_upstream([]),
        Healthy(),
        up_set(gfirst, #{1 => {agent(8), now_ms() - 5}, 2 => {agent(9), now_ms() - 5}}),
        up_set(gdeliv, [{now_ms(), agent(7)}]),
        ?assertEqual([{agent(1), replay, false}], tick_signals()),
        %% a shared failure (two failing heads, no delivery after either): a probe only. One
        %% replay goes; the second owed agent is held, and asked no sooner than 30 s after
        Fresh(),
        _ = yuzu_gw_guardian_store:delete_owed(owed(agent(2))),
        ok = yuzu_gw_guardian_store:mark_owed(agent(2), now_ms() - 4000),
        restart_upstream([]),
        Healthy(),
        up_set(gfirst, #{1 => {agent(8), now_ms()}, 2 => {agent(9), now_ms()}}),
        ?assertEqual([{agent(1), replay, false}, {agent(2), hold, false}],
                     lists:sort(tick_signals())),
        ?assertEqual({asked, owed}, {owed_state(agent(1)), owed_state(agent(2))}),
        ?assertEqual([], [R || {_, replay, _} = R <- tick_signals()]),
        %% half_open: a Guardian delivery in the last 30 s is the evidence, an older one is not
        Fresh(),
        _ = yuzu_gw_guardian_store:delete_owed(owed(agent(2))),
        restart_upstream([]),
        Healthy(),
        up_set(cb_state, half_open),
        up_set(gdeliv, [{now_ms() - 31000, agent(7)}]),
        ?assertEqual([{agent(1), hold, false}], tick_signals()),
        up_set(gdeliv, [{now_ms() - 1000, agent(7)}]),
        ?assertEqual([{agent(1), replay, false}], tick_signals())
    end).

handle_gate_reason(_Event, _Measurements, #{reason := Reason}, Test) ->
    Test ! {gate_reason, Reason}.

%% #10803 (sre-1). The reason is read in the same evaluation as the gate, so the two cannot
%% disagree: the node shows `open' exactly when a replay may go, and any other reason with the
%% replay held back (a hold only). `shared_failure' is the probe: the gate is open for one replay
%% in 30 s and the reason says why it is not wide open. Precedence, written out: a stopping process,
%% then the breaker, then no recent success, then no table, then a shared failure, then open.
the_gate_reason_is_reported_from_the_same_reading() ->
    Test = self(),
    Id = {?MODULE, gate_reason, erlang:unique_integer([positive])},
    ok = telemetry:attach(Id, [yuzu, gw, guardian, replay_gate], fun ?MODULE:handle_gate_reason/4, Test),
    try
        with_spy_sessions([agent(1)], fun() ->
            Healthy = fun() -> up_set(glast_ok_ms, now_ms()) end,
            Reading = fun(Setup) ->
                          restart_upstream([]),
                          _ = yuzu_gw_guardian_store:delete_owed(owed(agent(1))),
                          ok = yuzu_gw_guardian_store:mark_owed(agent(1), now_ms() - 5000),
                          Setup(),
                          _ = drain_gate_reasons(),
                          Signals = tick_signals(),
                          Why = case drain_gate_reasons() of [] -> none; Seen -> lists:last(Seen) end,
                          {Why, [S || {_, S, _} <- Signals]}
                      end,
            Cases = [{open, [replay], fun() -> Healthy() end},
                     {stopping, [hold], fun() -> Healthy(), up_set(mode, stopping) end},
                     {breaker, [hold], fun() -> Healthy(), up_set(cb_state, open) end},
                     {breaker, [hold], fun() -> Healthy(), up_set(cb_state, half_open) end},
                     {open, [replay], fun() -> Healthy(), up_set(cb_state, half_open),
                                                up_set(gdeliv, [{now_ms() - 1000, agent(7)}]) end},
                     {no_recent_success, [hold], fun() -> ok end},
                     {no_recent_success, [hold], fun() -> up_set(glast_ok_ms, now_ms() - 31000) end},
                     %% precedence: an open breaker AND a stale success is the breaker; a
                     %% stopping process outranks both
                     {breaker, [hold], fun() -> up_set(cb_state, open) end},
                     {stopping, [hold], fun() -> up_set(mode, stopping), up_set(cb_state, open) end},
                     {shared_failure, [replay], fun() -> Healthy(),
                          up_set(gfirst, #{1 => {agent(8), now_ms()}, 2 => {agent(9), now_ms()}}) end},
                     {no_recent_success, [hold], fun() ->
                          up_set(gfirst, #{1 => {agent(8), now_ms()}, 2 => {agent(9), now_ms()}}) end}],
            [?assertEqual({Why, Sent}, Reading(Setup)) || {Why, Sent, Setup} <- Cases],
            %% no hold table: the gate cannot be read, so it is shut and says so
            ?assertEqual({no_table, []},
                         Reading(fun() -> Healthy(), yuzu_gw_guardian_store:delete_table() end))
        end)
    after
        telemetry:detach(Id)
    end.

drain_gate_reasons() ->
    receive {gate_reason, R} -> [R | drain_gate_reasons()] after 0 -> [] end.

%% #10803 (qe-1; g3-qe: the mutants held => 0, bytes => 0, max * 2 and max_bytes * 2 all
%% survived the whole module). guardian_signal_gate/2 hands yuzu_gw_guardian_signal:tick/3 four
%% numbers, and "a full tail fits within half the entry cap and half the byte budget" is only as
%% good as they are. Four DIFFERENT values (max 1000, 8 MiB of bytes, 117 held entries, about 3.25
%% MiB of bytes) so that a swap of held with bytes, or of max with max_bytes, shows as well. Room is
%% (Max div 2 - Held) div 384 >= 1, i.e. at most 116 held of 1000, and
%% (MaxBytes div 2 - Bytes) div 786432 >= 1, i.e. at most 3,407,872 bytes of 8 MiB: the replay goes at
%% exactly the bound and only the hold goes one frame past it.
the_gate_reads_the_holds_counts_and_limits() ->
    stop_upstream(),
    yuzu_gw_guardian_store:delete_table(),
    application:set_env(yuzu_gw, guardian_hold_max, 1000),
    application:set_env(yuzu_gw, guardian_hold_max_bytes, 8 * 1048576),
    ok = yuzu_gw_guardian_store:ensure_table(fun() -> undefined end),
    ?assertMatch(#{max := 1000, max_bytes := 8388608}, yuzu_gw_guardian_store:limits()),
    start_upstream(),
    with_spy_sessions([agent(1)], fun() ->
        Hold = fun(N, Frame) ->
                   %% N entries held in all, of this frame, over agents of 8 each (the per-agent bound)
                   lists:foreach(fun(S) -> yuzu_gw_guardian_store:delete(S) end,
                                 [maps:get(seq, E) || E <- yuzu_gw_guardian_store:scan()]),
                   [{ok, _} = yuzu_gw_guardian_store:admit(<<"h-", (integer_to_binary(I div 8))/binary>>,
                                                           Frame, now_ms())
                    || I <- lists:seq(1, N)],
                   ?assertEqual(N, held())
               end,
        %% a fresh, ready, never-held row, a healthy node, one tick: what does it send?
        Signals = fun() ->
                      _ = yuzu_gw_guardian_store:delete_owed(owed(agent(1))),
                      ok = yuzu_gw_guardian_store:mark_owed(agent(1), now_ms() - 5000),
                      up_set(glast_ok_ms, now_ms()),
                      [Sig || {_, Sig, _} <- tick_signals()]
                  end,
        %% entries: small frames, so the byte half is far from its bound
        Small = frame(1),
        Hold(116, Small),
        ?assertEqual([replay], Signals()),
        Hold(117, Small),
        ?assertEqual([hold], Signals()),
        %% bytes: frames of a size that puts the bound between n and n + 1 of them, the count far
        %% from its bound
        Big = #{plugin => <<"__guard__">>, action => <<"event">>, payload => binary:copy(<<7>>, 100000)},
        Size = yuzu_gw_guardian_store:frame_bytes(Big),
        Fits = 3407872 div Size,
        ?assert(Fits * Size =< 3407872 andalso (Fits + 1) * Size > 3407872),
        ?assert(Fits + 1 < 116),
        Hold(Fits, Big),
        ?assertEqual([replay], Signals()),
        Hold(Fits + 1, Big),
        ?assertEqual([hold], Signals())
    end).

%% #10803 (qe-3). "A fault in it is logged (at most once a second) and costs this tick's
%% signals, never this process: it also drives the notify path." Pinned for the three ways a call
%% can fail: if the signal module raises, the upstream process is the same process, its signal
%% memory is what it was, the fault is warned (once, under its own key), and the next tick, with the
%% module healthy again, sends the owed agent its hold.
a_fault_in_the_signal_tick_leaves_the_process_alive() ->
    meck:new(yuzu_gw_guardian_signal, [passthrough, no_link]),
    meck:new(yuzu_gw_safe_call, [passthrough, no_link]),
    try
        with_spy_sessions([agent(1)], fun() ->
            ok = yuzu_gw_guardian_store:mark_owed(agent(1), now_ms() - 5000),
            Pid = whereis(yuzu_gw_upstream),
            Memory = up_get(gsig),
            [begin
                 meck:expect(yuzu_gw_guardian_signal, tick, fun(_, _, _) -> Fault() end),
                 meck:reset(yuzu_gw_safe_call),
                 yuzu_gw_upstream ! guardian_tick,
                 barrier(),
                 ?assertEqual({Name, Pid}, {Name, whereis(yuzu_gw_upstream)}),
                 ?assert(is_process_alive(Pid)),
                 ?assertEqual({Name, Memory}, {Name, up_get(gsig)}),
                 ?assertEqual({Name, 1},
                              {Name, length([x || {_, {yuzu_gw_safe_call, warn_limited,
                                                       [guardian_signal_tick_failed | _]}, _}
                                                      <- meck:history(yuzu_gw_safe_call)])}),
                 ?assertEqual([], drain_signals())
             end || {Name, Fault} <- [{error, fun() -> erlang:error(boom) end},
                                      {exit, fun() -> exit(boom) end},
                                      {throw, fun() -> throw(boom) end}]],
            %% healthy again: the very next tick signals, in the same process
            meck:expect(yuzu_gw_guardian_signal, tick,
                        fun(Now, Gate, Sig) -> meck:passthrough([Now, Gate, Sig]) end),
            ?assertMatch([{_, hold, false}], tick_signals()),
            ?assertEqual(Pid, whereis(yuzu_gw_upstream))
        end)
    after
        meck:unload(yuzu_gw_safe_call),
        meck:unload(yuzu_gw_guardian_signal)
    end.

owed_state(Agent) -> case owed(Agent) of none -> none; #{state := S} -> S end.

%% S5: the owed rows are in the supervisor's table, not in the upstream process, so a
%% restarted process sends the replay the old one had not yet sent, and adopts nothing and
%% forgets nothing of the rounds the old one had out (#10803): a round runs its
%% timeout from the row's own AskMs, so a round asked 40 s ago is not asked again, and one
%% asked 70 s ago times out, with a hold.
replays_survive_an_upstream_restart() ->
    with_spy_sessions([agent(1), agent(2), agent(3)], fun() ->
        ok = yuzu_gw_guardian_store:mark_owed(agent(1), now_ms() - 5000),
        ok = yuzu_gw_guardian_store:mark_owed(agent(2), now_ms() - 100000),
        {ok, _} = yuzu_gw_guardian_store:ask(agent(2), <<"gwg-test-ask">>, now_ms() - 40000),
        ok = yuzu_gw_guardian_store:mark_owed(agent(3), now_ms() - 100000),
        {ok, _} = yuzu_gw_guardian_store:ask(agent(3), <<"gwg-test-ask">>, now_ms() - 70000),
        Old = whereis(yuzu_gw_upstream),
        exit(Old, kill),
        await(fun() -> not is_process_alive(Old) end),
        restart_upstream([]),
        up_set(glast_ok_ms, now_ms()),
        ?assertEqual([{agent(1), replay, false}, {agent(3), hold, true}],
                     lists:sort(tick_signals())),
        ?assertEqual({asked, asked, owed},
                     {owed_state(agent(1)), owed_state(agent(2)), owed_state(agent(3))})
    end).

%% FLIPPED (UP-17): the wake-up of a frame is no answer to a replay (the agent's `done' is).
%% It only stamps the time of the agent's last frame for its round's timeout.
a_wake_after_the_replay_answers_it() ->
    with_spy_sessions([agent(1)], fun() ->
        block_workers(),
        restart_upstream([]),
        fwd(agent(1), 1),
        ok = yuzu_gw_guardian_store:mark_owed(agent(1), now_ms() - 5000),
        barrier(),
        up_set(glast_ok_ms, now_ms()),
        ?assertEqual([{agent(1), replay, false}], tick_signals()),
        FrameAt = fun() ->
                      {sig, Frames, _Absent, _ProbeMs, _Acks, _AckCount} = up_get(gsig),
                      maps:get(agent(1), Frames, none)
                  end,
        Asked = FrameAt(),
        ?assert(is_integer(Asked)),
        %% a frame admitted after the replay is woken up: the round is still out, and the
        %% reservation still counts
        timer:sleep(5),
        fwd(agent(1), 2),
        barrier(),
        ?assert(FrameAt() > Asked),
        ?assertEqual(asked, owed_state(agent(1))),
        ?assertEqual(1, yuzu_gw_guardian_store:asked_count()),
        ?assertEqual([], tick_signals())
    end).

drain_owed_events() ->
    receive {owed, _} = E -> [E | drain_owed_events()] after 0 -> [] end.

guardian_results_feed_the_breaker() ->
    %% closed (threshold 3): failures that are not consecutive never open it, a
    %% delivery between them resets the count
    Fail = {error, connection_refused},
    behave(sequence([Fail, Fail, acked(), Fail, Fail, acked()])),
    fwd(agent(1), 1),
    deliver_until(1),
    fwd(agent(2), 2),
    deliver_until(2),
    ?assertEqual(closed, yuzu_gw_upstream:circuit_state()),
    %% an acknowledged=false answer is no failure and no recovery: four in a row
    %% change nothing
    behave(fun(_, _, _) -> {ok, #{acknowledged => false}, #{}} end),
    fwd(agent(3), 3),
    [begin
         await(fun() -> c(forward_retried, unacknowledged) >= I end),
         expedite()
     end || I <- lists:seq(1, 4)],
    ?assertEqual(closed, yuzu_gw_upstream:circuit_state()),
    %% three consecutive failures open it, and the hold then waits
    behave(fun(_, _, _) -> Fail end),
    expedite(),
    await(fun() -> expedite(), yuzu_gw_upstream:circuit_state() =:= open end),
    Calls = calls(),
    fwd(agent(4), 4),
    barrier(),
    ?assertEqual(Calls, calls()),
    %% half_open with one endpoint: a delivered forward does not close the breaker, a
    %% failed one does not reopen it, and none is the probe
    behave(fun(_, _, _) -> acked() end),
    half_open(),
    await(fun() -> held() =:= 0 end),
    ?assertEqual(half_open, yuzu_gw_upstream:circuit_state()),
    behave(fun(_, _, _) -> Fail end),
    fwd(agent(21), 21),
    await(fun() -> calls() > Calls + 2 end),
    ?assertEqual(half_open, yuzu_gw_upstream:circuit_state()).

%% Put the held entries back in the index until Count forwards were delivered.
deliver_until(Count) ->
    await(fun() -> expedite(), c(forward_delivered) >= Count end).

held_frames_are_never_in_the_mailbox_or_the_state() ->
    Pid = whereis(yuzu_gw_upstream),
    ok = sys:suspend(Pid),
    try
        Secret = #{plugin => <<"__guard__">>, payload => <<"secret-payload">>,
                   output => <<"secret-output">>},
        ok = yuzu_gw_upstream:forward_guardian_message(agent(1), Secret),
        {messages, Msgs} = process_info(Pid, messages),
        ?assertMatch([{'$gen_cast', {guardian_wake, _, <<"agent-1">>}}], Msgs),
        ?assertEqual(nomatch, string:find(lists:flatten(io_lib:format("~p", [Msgs])), "secret"))
    after
        ok = sys:resume(Pid)
    end,
    await(fun() -> c(forward_delivered) =:= 1 end),
    %% the state and its status carry no frame, held or in flight
    block_workers(),
    fwd(agent(2), 2),
    {W, _} = entered(),
    State = sys:get_state(yuzu_gw_upstream),
    Status = lists:flatten(io_lib:format("~p", [yuzu_gw_upstream:format_status(
                                                  #{state => State})])),
    ?assertEqual(nomatch, string:find(Status, "secret")),
    ?assertEqual(nomatch, string:find(lists:flatten(io_lib:format("~p", [State])), "secret")),
    release(W, acked()).

upstream_kill_and_restart_loses_none() ->
    restart_upstream([{guardian_forward_max_inflight, 4}]),
    block_workers(),
    Agents = [agent(I) || I <- lists:seq(1, 10)],
    [fwd(A, I) || {I, A} <- lists:zip(lists:seq(1, 10), Agents)],
    Old = [entered() || _ <- lists:seq(1, 4)],
    barrier(),
    ?assertEqual(10, held()),
    Pid = whereis(yuzu_gw_upstream),
    exit(Pid, kill),
    await(fun() -> whereis(yuzu_gw_upstream) =:= undefined end),
    %% everything is still in the table; four were in flight
    ?assertEqual(10, held()),
    ?assertEqual(4, length([E || E = #{in_flight := true} <- yuzu_gw_guardian_store:scan()])),
    %% the restarted process answers at once
    behave(fun(_, _, _) -> acked() end),
    start_upstream(),
    await(fun() -> c(forward_delivered) =:= 10 end),
    ?assertEqual(10, c(forward_recovered)),
    ?assertEqual(0, given_up()),
    await(fun() -> held() =:= 0 end),
    %% the old workers finish into nothing
    [release(W, acked()) || {W, _} <- Old],
    ?assertEqual(10, c(forward_accepted)),
    assert_balanced().

recovered_in_flight_twice_is_crashed() ->
    restart_upstream([{guardian_forward_max_inflight, 4}]),
    block_workers(),
    fwd(agent(1), 1),
    _ = entered(),
    exit(whereis(yuzu_gw_upstream), kill),
    await(fun() -> whereis(yuzu_gw_upstream) =:= undefined end),
    %% restart once: the entry comes back with its attempts raised, and is sent again
    start_upstream(),
    _ = entered(),
    ?assertEqual(1, c(forward_recovered)),
    exit(whereis(yuzu_gw_upstream), kill),
    await(fun() -> whereis(yuzu_gw_upstream) =:= undefined end),
    %% restart twice: the entry that kept killing its sender is given up
    start_upstream(),
    await(fun() -> c(forward_returned, crashed) =:= 1 end),
    ?assertEqual(0, held()),
    release_blocked().

wake_after_recovery_is_a_duplicate() ->
    trip_open(),
    fwd(agent(1), 1),
    barrier(),
    [#{seq := Seq}] = yuzu_gw_guardian_store:scan(),
    %% a second process instance indexes it from the table; a wake for the same Seq
    %% (as the stale cast of the first instance would be) must not queue it twice
    exit(whereis(yuzu_gw_upstream), kill),
    await(fun() -> whereis(yuzu_gw_upstream) =:= undefined end),
    start_upstream(),
    gen_server:cast(yuzu_gw_upstream, {guardian_wake, Seq, agent(1)}),
    gen_server:cast(yuzu_gw_upstream, {guardian_wake, Seq, agent(1)}),
    barrier(),
    ?assertEqual(1, yuzu_gw_guardian_queue:size(up_get(gq))),
    ?assertEqual(1, c(forward_recovered)).

terminate_keeps_the_table() ->
    trip_open(),
    [fwd(agent(I), I) || I <- lists:seq(1, 3)],
    barrier(),
    stop_upstream(),
    ?assertEqual(3, held()),
    ?assertEqual(0, given_up()),
    start_upstream(),
    ?assertEqual(3, c(forward_recovered)).

max_inflight_only_lowers() ->
    restart_upstream([{guardian_forward_max_inflight, 7}]),
    ?assertEqual(7, up_get(gwin)),
    ?assertEqual(7, up_get(gwin_max)),
    %% above the compile-time cap the key is invalid, so the cap stays
    restart_upstream([{guardian_forward_max_inflight, 51}]),
    ?assertEqual(?MAX_INFLIGHT, up_get(gwin)),
    restart_upstream([{guardian_forward_max_inflight, 0}]),
    ?assertEqual(?MAX_INFLIGHT, up_get(gwin)).

reserved_streams_is_61() ->
    ?assertEqual(61, yuzu_gw_upstream:reserved_streams()),
    restart_upstream([{guardian_forward_max_inflight, 3}]),
    ?assertEqual(61, yuzu_gw_upstream:reserved_streams()).

classification() ->
    C = fun yuzu_gw_upstream:classify_guardian_result/1,
    ?assertEqual(delivered, C({ok, #{acknowledged => true}})),
    ?assertEqual(delivered, C({ok, #{}})),
    ?assertEqual(delivered, C({ok, not_a_map})),
    ?assertEqual({retry, unacknowledged, counted}, C({ok, #{acknowledged => false}})),
    ?assertEqual({retire, rejected}, C({local_error, {error, request_too_large}})),
    %% FLIPPED (#10803): only INVALID_ARGUMENT is the server saying a
    %% report can never be stored. NOT_FOUND, ALREADY_EXISTS, FAILED_PRECONDITION and OUT_OF_RANGE
    %% are never answered on this call by contract, so one that arrives is a server mistake, and a
    %% mistake must return the report, not lose it: a counted retry.
    ?assertEqual({retire, rejected}, C({error, {<<"3">>, <<"m">>}})),
    [?assertEqual({retry, status, counted}, C({error, {S, <<"m">>}})) ||
        S <- [<<"5">>, <<"6">>, <<"9">>, <<"11">>]],
    ?assertEqual({retry, timeout, counted}, C({error, {<<"4">>, <<"m">>}})),
    ?assertEqual({retry, transport, uncounted}, C({error, {<<"14">>, <<"m">>}})),
    ?assertEqual({retry, stream_limit, uncounted}, C({error, {<<"8">>, <<"m">>}})),
    ?assertEqual({retry, stream_limit, uncounted}, C({error, too_many_streams})),
    ?assertEqual({retry, transport, uncounted}, C({error, {connection_lost, self()}})),
    ?assertEqual({retry, transport, uncounted}, C({error, circuit_open})),
    ?assertEqual({retry, transport, uncounted}, C({error, {internal, <<"connection_refused">>}})),
    ?assertEqual({retry, timeout, counted}, C({error, {internal, <<"timeout">>}})),
    [?assertEqual({retry, status, counted}, C({error, {S, <<"m">>}})) ||
        S <- [<<"2">>, <<"13">>, <<"12">>, <<"7">>, <<"15">>, <<"16">>, <<"10">>]],
    ?assertEqual({retry, transport, uncounted}, C({error, some_unknown_shape})).

%% CH-21 (#10803; UP-21, UP-28): the classifier pinned for every gRPC status 0 to 16, as
%% written out here and not read from the macro. Exactly one status retires a report as lost:
%% INVALID_ARGUMENT (3), the server's own statement that this report can never be stored, plus
%% a local encode error. Every other status, and every shape the list does not know, is a
%% delivery or a retry: a change to this table is a decision, not a refactor. The breaker's
%% five-status macro is a different question and is unchanged (its own tests pin it).
classification_of_every_status() ->
    C = fun(S) -> yuzu_gw_upstream:classify_guardian_result({error, {integer_to_binary(S), <<"m">>}}) end,
    Expected = #{0 => {retry, status, counted},         %% OK is not an error answer: not delivered by an error tuple
                 1 => {retry, status, counted},         %% CANCELLED
                 2 => {retry, status, counted},         %% UNKNOWN
                 3 => {retire, rejected},               %% INVALID_ARGUMENT: the one terminal
                 4 => {retry, timeout, counted},        %% DEADLINE_EXCEEDED
                 5 => {retry, status, counted},         %% NOT_FOUND
                 6 => {retry, status, counted},         %% ALREADY_EXISTS
                 7 => {retry, status, counted},         %% PERMISSION_DENIED
                 8 => {retry, stream_limit, uncounted}, %% RESOURCE_EXHAUSTED
                 9 => {retry, status, counted},         %% FAILED_PRECONDITION
                 10 => {retry, status, counted},        %% ABORTED
                 11 => {retry, status, counted},        %% OUT_OF_RANGE
                 12 => {retry, status, counted},        %% UNIMPLEMENTED
                 13 => {retry, status, counted},        %% INTERNAL
                 14 => {retry, transport, uncounted},   %% UNAVAILABLE
                 15 => {retry, status, counted},        %% DATA_LOSS
                 16 => {retry, status, counted}},       %% UNAUTHENTICATED
    ?assertEqual(Expected, maps:from_list([{S, C(S)} || S <- lists:seq(0, 16)])),
    Retired = [S || S <- lists:seq(0, 16), case C(S) of {retire, _} -> true; _ -> false end],
    ?assertEqual([3], Retired),
    %% the local encode error is the other terminal; nothing else a worker can return is
    ?assertEqual({retire, rejected},
                 yuzu_gw_upstream:classify_guardian_result({local_error, {error, request_too_large}})),
    Shapes = [{ok, #{acknowledged => true}}, {ok, #{acknowledged => false}}, {ok, #{}},
              {error, circuit_open}, {error, too_many_streams}, {error, {connection_lost, self()}},
              {error, {internal, <<"x">>}}, {error, {internal, <<"timeout">>}},
              {error, some_unknown_shape}, {error, {not_a_status, <<"m">>}}, timeout, undefined,
              {error, {<<"99">>, <<"m">>}}, {error, {<<"-1">>, <<"m">>}}, {error, {<<>>, <<>>}}],
    ?assertEqual([], [R || R <- Shapes,
                           case yuzu_gw_upstream:classify_guardian_result(R) of
                               {retire, _} -> true;
                               _           -> false
                           end]).

%% A server that answers NOT_FOUND on the Guardian call (a contract mistake) loses nothing: the
%% report is retried, counted, and ends returned and owed after the limit, never lost.
a_server_mistake_on_the_contract_returns_the_report() ->
    Agents = [agent(I) || I <- lists:seq(1, 2)],
    with_sessions(Agents, fun() ->
        high_threshold(),
        behave(fun(_N, _A, _F) -> {error, {<<"5">>, <<"not found">>}, #{}} end),
        fwd(agent(1), 1),
        await(fun() -> c(forward_retried, status) >= 1 end),
        ?assertEqual(0, c(forward_lost)),
        ?assertEqual(0, c(forward_lost, rejected)),
        expedite(),
        await(fun() -> c(forward_returned) >= 1 orelse c(forward_retried, status) >= 3 end),
        ?assertEqual(0, c(forward_lost))
    end).

%%%===================================================================
%%% CH-12 and CH-13 (#10803; g5-chaos CH-12, CH-13 as adjusted)
%%%
%%% Ruling: the gateway never ends a report on its own inference (a `poison' retirement is
%%% returned and owed, so the agent's copy comes back by replay), and the replay gate closes
%%% only for a failure the whole node shares. The agent side is a model: a session for each
%%% agent that keeps its latest report and, on a `replay', forwards it through the real
%%% admission and answers `done' with the ask's id, as the session does with the agent's reply.
%%% The server side is a ledger the mocked client fills with every acknowledged report.
%%%===================================================================

%% The report an agent holds: one per agent, so the ledger can be compared with the model.
verdict(Agent) -> #{plugin => <<"__guard__">>, action => <<"event">>, payload => Agent}.

with_model_agents(Agents, Mode, Fun) ->
    ok = yuzu_gw_test_registry:ensure(),
    Test = self(),
    Pids = [begin
                P = spawn(fun() -> model_loop(Test, A, Mode) end),
                ok = yuzu_gw_registry:register_agent(A, P, <<"s-", A/binary>>, [], <<>>),
                P
            end || A <- Agents],
    try Fun()
    after
        [begin ok = yuzu_gw_registry:deregister_agent(A), P ! stop end
         || {A, P} <- lists:zip(Agents, Pids)]
    end.

model_loop(Test, Agent, Mode) ->
    receive
        {'$gen_cast', {guardian_signal, replay, Id, _Resent, RowSession}} ->
            Test ! {replayed, Agent},
            case Mode of
                resend ->
                    ok = yuzu_gw_upstream:forward_guardian_message(
                           Agent, verdict(Agent), #{session => RowSession, peer => <<"10.0.0.1">>});
                done ->
                    ok
            end,
            _ = yuzu_gw_guardian_store:done(Agent, Id, now_ms(), yuzu_gw_guardian_signal:new_id()),
            model_loop(Test, Agent, Mode);
        {'$gen_cast', {guardian_signal, _Hold, _Id, _Resent, _RowSession}} ->
            model_loop(Test, Agent, Mode);
        stop ->
            ok
    end.

drain_replayed(Seen) ->
    receive {replayed, A} -> drain_replayed(Seen#{A => true}) after 0 -> Seen end.

%% Tick the upstream process until every agent in Agents has been replayed or MaxTicks ticks
%% have run; Between(I) runs before tick I (the healthy traffic). Returns {Ticks, Replayed, Seen}.
replay_ticks(Agents, MaxTicks, Between) ->
    replay_ticks(Agents, MaxTicks, Between, #{}, 0).

replay_ticks(Agents, MaxTicks, Between, Seen0, I) ->
    Seen = drain_replayed(Seen0),
    Count = length([A || A <- Agents, maps:is_key(A, Seen)]),
    case Count =:= length(Agents) orelse I >= MaxTicks of
        true  -> {I, Count, Seen};
        false ->
            Between(I),
            yuzu_gw_upstream ! guardian_tick,
            barrier(),
            timer:sleep(40),
            replay_ticks(Agents, MaxTicks, Between, Seen, I + 1)
    end.

%% One report of an agent with no row and no trouble is delivered before each tick.
healthy_traffic() ->
    fun(I) ->
        D = c(forward_delivered),
        fwd(agent(5000 + I), I),
        await(fun() -> c(forward_delivered) > D end)
    end.

no_traffic() -> fun(_) -> ok end.

%% Every agent in Agents is owed, ready now (a row left by an earlier run is replaced).
owe_all(Agents) ->
    Since = now_ms() - 5000,
    [begin
         _ = yuzu_gw_guardian_store:delete_owed(owed(A)),
         ok = yuzu_gw_guardian_store:mark_owed(A, Since)
     end || A <- Agents],
    ok.

owed_agents(N) -> [agent(I) || I <- lists:seq(1, N)].

fail_agents(Failing, Answer) ->
    behave(fun(_N, A, _F) ->
               case lists:member(A, Failing) of
                   true  -> Answer;
                   false -> acked()
               end
           end).

status13() -> {error, {<<"13">>, <<"internal">>}, #{}}.

%% The ticks a full replay of Agents takes with nothing wrong: what the other runs are
%% measured against (no wall-clock figure).
ch13_baseline(Agents) ->
    owe_all(Agents),
    {T0, Count, _} = replay_ticks(Agents, 10, healthy_traffic()),
    ?assertEqual(length(Agents), Count),
    ?assert(T0 =< 3),
    T0.

ch13_bound(T0) -> trunc(T0 * 1.5) + 2.

%% (a) perf-1: one agent's forwards fail while healthy traffic delivers: the gate stays open.
ch13_a_one_failing_head() ->
    Agents = owed_agents(300),
    with_model_agents(Agents, done, fun() ->
        T0 = ch13_baseline(Agents),
        fail_agents([<<"agent-x">>], status13()),
        fwd(<<"agent-x">>, 1),
        await(fun() -> c(forward_retried, status) >= 1 end),
        ?assert(map_size(up_get(gfirst)) >= 1),
        owe_all(Agents),
        {Ticks, Count, _} = replay_ticks(Agents, ch13_bound(T0), healthy_traffic()),
        ?assertEqual({300, true}, {Count, Ticks =< ch13_bound(T0)}),
        %% the failing head was there all along: the gate was open, not the head gone
        ?assert(map_size(up_get(gfirst)) >= 1),
        ?debugFmt("CH-13 a: 300 agents replayed in ~b ticks (baseline ~b) with one failing head", [Ticks, T0])
    end).

%% (b) hp-2: a heartbeat success is upstream health. No Guardian delivery at all: only the
%% buffer's own flush, through the real buffer and the mocked client. A failed flush is none.
ch13_b_a_heartbeat_opens_the_gate() ->
    Agents = owed_agents(300),
    application:set_env(yuzu_gw, heartbeat_batch_interval_ms, 60000),
    {ok, Buffer} = yuzu_gw_heartbeat_buffer:start_link(),
    unlink(Buffer),
    try
        with_model_agents(Agents, done, fun() ->
            owe_all(Agents),
            %% nothing has succeeded: shut
            ?assertMatch({_, 0, _}, replay_ticks(Agents, 2, no_traffic())),
            %% a heartbeat flush that fails is no health
            other(fun() -> {error, connection_refused} end),
            queue_heartbeat(),
            _ = yuzu_gw_heartbeat_buffer:flush_sync(),
            ?assertMatch({_, 0, _}, replay_ticks(Agents, 2, no_traffic())),
            %% one that is answered is
            other(fun() -> {ok, #{acknowledged_count => 0}, #{}} end),
            ?assertEqual(ok, yuzu_gw_heartbeat_buffer:flush_sync()),
            ?assertEqual(0, c(forward_delivered)),
            {Ticks, Count, _} = replay_ticks(Agents, 4, no_traffic()),
            ?assertEqual({300, true}, {Count, Ticks =< 3}),
            ?assertEqual(0, c(forward_delivered))
        end)
    after
        catch gen_server:stop(Buffer, shutdown, 5000)
    end.

queue_heartbeat() ->
    yuzu_gw_heartbeat_buffer:queue_heartbeat(#{session_id => <<"hb-session">>,
                                               sent_at => #{millis_epoch => 1700000000000}}).

%% Two agents fail and nothing else is delivering: the failure may be the node's. Both heads
%% classify `none', so the gate admits one probe replay and no more; when the failures end the
%% heads clear and the whole fleet is replayed within the usual bound.
ch13_c_a_shared_failure_closes_and_reopens() ->
    Agents = owed_agents(300),
    with_model_agents(Agents, done, fun() ->
        high_threshold(),
        other(fun() -> {ok, #{acknowledged => true}, #{}} end),
        {ok, _} = yuzu_gw_upstream:proxy_register(#{info => #{}}),
        Failing = [<<"agent-x1">>, <<"agent-x2">>],
        fail_agents(Failing, status13()),
        fwd(hd(Failing), 1),
        fwd(lists:last(Failing), 2),
        await(fun() -> c(forward_retried, status) >= 2 end),
        owe_all(Agents),
        {_, Probed, Seen} = replay_ticks(Agents, 3, no_traffic()),
        ?assert(Probed =< 1),
        %% the failures end: the heads are delivered and the gate is open within a tick
        behave(fun(_, _, _) -> acked() end),
        expedite(),
        await(fun() -> held() =:= 0 end),
        ?assertEqual(0, map_size(up_get(gfirst))),
        {Ticks, Count, _} = replay_ticks(Agents, 3, no_traffic(), Seen, 0),
        ?assertEqual({300, true}, {Count, Ticks =< 3})
    end).

%% (d) UP-28: an agent that keeps sending reports that fail (a fresh one whenever the last is
%% given up) does not hold the others' replays back, and is itself replayed no more than once.
ch13_d_a_repeating_failing_agent() ->
    Agents = owed_agents(300),
    X = <<"agent-x">>,
    with_model_agents([X | Agents], done, fun() ->
        T0 = ch13_baseline(Agents),
        fail_agents([X], status13()),
        Between = fun(I) ->
                      case yuzu_gw_guardian_store:agent_count(X) of
                          0 -> fwd(X, I);
                          _ -> ok
                      end,
                      (healthy_traffic())(I),
                      [expedite() || _ <- lists:seq(1, 3)]
                  end,
        owe_all(Agents),
        {Ticks, Count, Seen} = replay_ticks(Agents, ch13_bound(T0), Between),
        ?assertEqual({300, true}, {Count, Ticks =< ch13_bound(T0)}),
        %% whatever X was asked, it was asked once, by the backoff of its own row
        ?assertNot(maps:is_key(X, Seen) andalso c(forward_returned, attempts) + c(forward_returned, poison) > 2)
    end).

%% (e) hp-3: a single endpoint's breaker that Guardian traffic opened and nothing on a quiet
%% node can close. Half open is no health by itself; half open with a Guardian forward
%% delivered in the last 30 s is.
ch13_e_a_half_open_breaker() ->
    Agents = owed_agents(300),
    with_model_agents(Agents, done, fun() ->
        trip_open(),
        half_open(),
        owe_all(Agents),
        %% an upstream call succeeded lately, but no Guardian forward was delivered: shut
        up_set(glast_ok_ms, now_ms()),
        ?assertMatch({_, 0, _}, replay_ticks(Agents, 2, no_traffic())),
        %% a Guardian forward is delivered while half open
        fwd(agent(5000), 1),
        await(fun() -> c(forward_delivered) =:= 1 end),
        ?assertEqual(half_open, yuzu_gw_upstream:circuit_state()),
        {Ticks, Count, _} = replay_ticks(Agents, 4, no_traffic()),
        ?assertEqual({300, true}, {Count, Ticks =< 3}),
        %% the delivery goes stale: 31 s later the gate is shut again
        up_set(gdeliv, [{now_ms() - 31000, agent(5000)}]),
        up_set(glast_ok_ms, now_ms()),
        owe_all(Agents),
        ?assertMatch({_, 0, _}, replay_ticks(Agents, 2, no_traffic()))
    end).

%% (f) two failing agents on a quiet node and 300 owed: the probe replay is answered by a
%% report that is delivered, which shows the failures are those two agents' own, and the gate
%% opens for the rest.
ch13_f_the_probe_opens_the_gate() ->
    Agents = owed_agents(300),
    with_model_agents(Agents, resend, fun() ->
        high_threshold(),
        other(fun() -> {ok, #{acknowledged => true}, #{}} end),
        {ok, _} = yuzu_gw_upstream:proxy_register(#{info => #{}}),
        Failing = [<<"agent-x1">>, <<"agent-x2">>],
        fail_agents(Failing, status13()),
        fwd(hd(Failing), 1),
        fwd(lists:last(Failing), 2),
        await(fun() -> c(forward_retried, status) >= 2 end),
        owe_all(Agents),
        %% the first tick: the probe, and only the probe
        yuzu_gw_upstream ! guardian_tick,
        barrier(),
        timer:sleep(60),
        Seen1 = drain_replayed(#{}),
        ?assertEqual(1, map_size(Seen1)),
        await(fun() -> c(forward_delivered) >= 1 end),
        {Ticks, Count, _} = replay_ticks(Agents, 6, no_traffic(), Seen1, 1),
        ?assertEqual({300, true}, {Count, Ticks =< 4}),
        ?assert(map_size(up_get(gfirst)) >= 1),
        ?debugFmt("CH-13 f: the probe replay at tick 1, all 300 by tick ~b", [Ticks])
    end).

%% CH-12 (#10803; sec-1, UP-20): a shard of N agents whose forwards fail with Answer
%% while one healthy agent delivers every round. Each shard report is returned and its agent
%% owed, none is lost; when the shard is healed the agents' copies reach the ledger by replay.
ch12_shard(Answer, N) ->
    high_threshold(),
    Shard = [<<"agent-shard-", (integer_to_binary(I))/binary>> || I <- lists:seq(1, N)],
    Ledger = ets:new(ch12_ledger, [public, set]),
    persistent_term:put({?MODULE, healed}, false),
    try
        behave(fun(_N, A, F) ->
                   case lists:member(A, Shard) andalso not persistent_term:get({?MODULE, healed}) of
                       true  -> Answer;
                       false -> ets:insert(Ledger, {A, F}), acked()
                   end
               end),
        with_model_agents(Shard, resend, fun() ->
            fwd(agent(0), 0),
            await(fun() -> c(forward_delivered) =:= 1 end),
            [ok = yuzu_gw_upstream:forward_guardian_message(
                    A, verdict(A), #{session => <<"s-", A/binary>>, peer => <<"10.0.0.1">>})
             || A <- Shard],
            Rounds = fun Loop(I) when I > 40 -> erlang:error(shard_not_given_up);
                         Loop(I) ->
                             case given_up() >= N of
                                 true -> I;
                                 false ->
                                     D = c(forward_delivered),
                                     fwd(agent(100 + I), I),
                                     await(fun() -> c(forward_delivered) > D end),
                                     expedite(),
                                     Loop(I + 1)
                             end
                     end,
            R = Rounds(1),
            await(fun() -> held() =:= 0 end),
            %% nothing is lost on the gateway's own inference
            ?assertEqual(0, c(forward_lost)),
            ?assertEqual(0, c(forward_lost, poison)),
            ?assertEqual(N, c(forward_returned, attempts) + c(forward_returned, poison)),
            [?assertMatch(#{state := S} when S =:= owed; S =:= asked, owed(A)) || A <- Shard],
            assert_balanced(),
            %% the shard heals; the owed agents are replayed and their reports delivered
            persistent_term:put({?MODULE, healed}, true),
            await(fun() ->
                      yuzu_gw_upstream ! guardian_tick,
                      lists:all(fun(A) -> ets:member(Ledger, A) end, Shard)
                  end),
            [?assertEqual([{A, verdict(A)}], ets:lookup(Ledger, A)) || A <- Shard],
            ?assertEqual(0, c(forward_lost)),
            ?debugFmt("CH-12: ~b agents given up after ~b rounds, none lost, all replayed", [N, R])
        end)
    after
        persistent_term:erase({?MODULE, healed}),
        ets:delete(Ledger)
    end.

ch12_a_timeouts_on_a_shard() -> ch12_shard(timeout_answer(), 30).
ch12_b_internal_on_a_shard() -> ch12_shard(status13(), 30).
ch12_c_unacknowledged_on_a_shard() -> ch12_shard({ok, #{acknowledged => false}, #{}}, 30).
ch12_d_a_lone_failing_agent() -> ch12_shard(status13(), 1).
