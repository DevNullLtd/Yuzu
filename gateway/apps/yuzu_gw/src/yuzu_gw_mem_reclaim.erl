%%%-------------------------------------------------------------------
%%% @doc Gives OS memory back after the agent population drops or turns over
%%% (a reconnect storm, or a fast connection ramp at start).
%%%
%%% After a connection storm or a drain, most of the memory the gateway still
%%% holds is garbage in the long-lived processes whose heaps grew during it
%%% (the Ranch connection supervisors, the acceptors, the registries): they
%%% are rarely collected because they are rarely busy afterwards. A full GC of
%%% them lets the VM return their carriers to the OS. On glibc, malloc_trim(0)
%%% then returns the free malloc arena pages (OpenSSL's, for one).
%%%
%%% Measured on 2026-10-29 (a transport + HTTP/2 probe, not the full gateway:
%%% 10,000 TLS connections, a 30,000-handshake storm, all closed; OrbStack
%%% arm64; dev's vm.args flags): two minutes after the close, OS anonymous
%%% memory above the pre-test level was +343 MiB on musl and +251 on glibc
%%% with nothing, about +150 on both with these GC passes, and +121 on glibc
%%% with the GC, malloc_trim and two other vm.args changes this module does
%%% not make. A single pass ran too early (the agent count falls before the
%%% closing connections' processes and buffers have gone), hence the second.
%%%
%%% What it does, in one gen_server:
%%%   reclaim   every interval_ms it reads the agent count (the size of the
%%%             registry table, O(1)) and keeps the peak. When the count has
%%%             fallen below the peak by drop_fraction of the peak AND by at
%%%             least min_drop agents, and min_gap_ms has passed since the
%%%             last pass, it garbage-collects every process holding more than
%%%             gc_min_bytes, then calls malloc_trim(0), logs one notice line,
%%%             and resets the peak to the current count. A follow-up pass
%%%             runs once the count has settled (below).
%%%   turnover  every tick also counts the agents that registered since the
%%%             previous tick (yuzu_gw_registry:registered_since/1). A storm
%%%             shorter than interval_ms can drop and restore the count
%%%             between two ticks, so the drop rule never sees it (at 5,000
%%%             agents on 2026-12-04 the count was back in 5.5 s and no pass
%%%             ran). When the turnover is at least min_drop and at least
%%%             drop_fraction of the peak, and min_gap_ms has passed since the
%%%             last pass, and no follow-up is pending, the settled pass below
%%%             is armed (no pass runs at once: the storm's garbage is still
%%%             being made). followup_ms 0 therefore also turns this off.
%%%   settle    the follow-up pass waits for the agent count to settle, not a
%%%             fixed time: it runs at the first tick at least followup_ms
%%%             after it was armed (the end of the first pass, or the tick
%%%             that saw the turnover) at which the last settle_ticks + 1
%%%             readings differ by at most settle_fraction of the highest,
%%%             and at the latest max(followup_ms, followup_max_ms) after it
%%%             was armed, unless a new drop pass replaces it first. A drop
%%%             that turns into a reconnect storm (the count falls, then
%%%             climbs back) gets its follow-up after the climb, when the
%%%             storm's garbage exists and can be collected; a drain that
%%%             stays down gets it at the first tick at least followup_ms
%%%             after the first pass (later, at the deadline, when a small
%%%             residual fleet keeps moving by more than settle_fraction).
%%%             Settling reads the count only: churn that keeps the count
%%%             steady while agents reconnect counts as settled. Measured
%%%             2026-12-04 at 5,000 agents (the 20,000-agent run was not
%%%             done): see the "Giving memory back after a drop" section of
%%%             docs/user-manual/gateway.md.
%%%   trim      every trim_interval_ms it calls malloc_trim(0) whatever the
%%%             count did.
%%%
%%% Cost. The turnover count is one ets:select_count over the agent table
%%% per tick, O(agents), in this process (so a very small interval_ms is
%%% costly on a large fleet). A pass walks erlang:processes() and reads
%%% process_info(P, memory)
%%% for each; only processes over gc_min_bytes are collected, so the ~2 KB
%%% hibernated agent connection processes of a large fleet are skipped. On
%%% 2026-10-29 a pass over 300,000 idle processes (plus 300 large ones to
%%% collect) took 350-450 ms on an Apple M5 Max laptop, almost all of it the
%%% walk; the time on the 100,000-agent rig (about 300,000 processes) is not
%%% measured yet. The pass runs in this process, never on an agent's path,
%%% and the malloc_trim NIF runs on a dirty CPU scheduler.
%%%
%%% malloc_trim is yuzu_gw_mem_trim, a NIF built only on glibc Linux. Where it
%%% is absent (the default Alpine image, macOS, Windows) the first trim logs
%%% one notice and every pass is GC only.
%%%
%%% This is an optional optimisation under a one_for_one supervisor with a
%%% restart intensity shared by the whole gateway, so nothing in it raises: a
%%% count_fun that raises or returns a non-integer skips the tick (the peak is
%%% kept, `count_errors' is incremented), a turnover_fun that raises or returns a non-integer counts 0,
%%% and an invalid configuration value (including a timer value above
%%% ?MAX_TIMER_MS, a portable ceiling below send_after's own limit) is replaced by its
%%% default with a warning. A state map from an older build of this module
%%% (a hot code load) is filled in with the keys it lacks, and its options
%%% are re-checked against this build's rules.
%%%
%%% Configuration: {yuzu_gw, [{mem_reclaim, #{...}}]}; see defaults/0 and
%%% docs/user-manual/gateway.md, "Giving memory back after a drop".
%%% `enabled => false' starts the server idle.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_mem_reclaim).
-behaviour(gen_server).

-export([start_link/0, start_link/1, reclaim_now/0, stats/0]).
-export([init/1, handle_call/3, handle_cast/2, handle_info/2]).
-ifdef(TEST).
-export([decide/3, settled/3, storm/3, validate/1]).
-endif.

-define(REGISTRY_TABLE, yuzu_gw_agents).
%% The longest timer accepted (about 49.7 days), a conservative portable
%% ceiling: erlang:send_after raises badarg past its own limit, which on
%% 64-bit OTP 28 is far higher (2^40 ms accepted, 2^50 refused). Every timer
%% key is held at most this.
-define(MAX_TIMER_MS, 16#FFFFFFFF).

-type opts() :: #{enabled => boolean(),
                  interval_ms => pos_integer(),
                  drop_fraction => number(),
                  min_drop => non_neg_integer(),
                  min_gap_ms => non_neg_integer(),
                  gc_min_bytes => non_neg_integer(),
                  followup_ms => non_neg_integer(),
                  followup_max_ms => non_neg_integer(),
                  settle_ticks => non_neg_integer(),
                  settle_fraction => number(),
                  turnover_fun => fun((integer()) -> non_neg_integer()),
                  trim => boolean(),
                  trim_interval_ms => non_neg_integer(),
                  count_fun => fun(() -> non_neg_integer())}.

-type trim_result() :: 0 | 1 | unsupported | nif_not_loaded | disabled.

defaults() ->
    #{enabled => true,
      interval_ms => 10000,
      %% a quarter of the peak and at least 1,000 agents: a storm or a
      %% drain, not ordinary churn
      drop_fraction => 0.25,
      min_drop => 1000,
      min_gap_ms => 60000,
      %% a hibernated agent connection is a few KB and is skipped; the Ranch
      %% supervisors, acceptors and registries that grow in a storm are not
      gc_min_bytes => 32768,
      %% a second pass once the closing connections have gone: the count
      %% falls before their processes and buffers are freed (0: no second pass)
      followup_ms => 30000,
      %% ... and not before the count has settled: moved by at most
      %% settle_fraction (of the larger reading) over settle_ticks ticks.
      %% settle_ticks 0: the follow-up runs at followup_ms, settled or not.
      settle_ticks => 2,
      settle_fraction => 0.02,
      %% the follow-up runs by this long after it was armed whatever the
      %% count does (never sooner than followup_ms), so a fleet that never
      %% settles still gets its second pass unless a new drop replaces it
      followup_max_ms => 90000,
      %% registrations at or after a system_time(millisecond)
      turnover_fun => fun yuzu_gw_registry:registered_since/1,
      %% malloc_trim(0) after each pass (glibc only; a no-op elsewhere)
      trim => true,
      %% malloc_trim(0) on its own every 5 minutes (0: never)
      trim_interval_ms => 300000,
      count_fun => fun registry_count/0}.

-spec start_link() -> {ok, pid()} | {error, term()}.
start_link() ->
    start_link(application:get_env(yuzu_gw, mem_reclaim, #{})).

-spec start_link(opts()) -> {ok, pid()} | {error, term()}.
start_link(Opts) ->
    gen_server:start_link({local, ?MODULE}, ?MODULE, Opts, []).

%% @doc Run a reclaim pass now, whatever the count did. Returns what it did.
-spec reclaim_now() -> map().
reclaim_now() ->
    gen_server:call(?MODULE, reclaim_now, 60000).

-spec stats() -> map().
stats() ->
    gen_server:call(?MODULE, stats).

init(Opts0) ->
    Opts = validate(Opts0),
    St = #{opts => Opts, peak => 0, last => undefined, reclaims => 0, trims => 0,
           count_errors => 0, trim_warned => false, last_result => none,
           followup => none, followups => 0, turnover_arms => 0,
           last_wall => erlang:system_time(millisecond)},
    case maps:get(enabled, Opts) of
        true ->
            _ = erlang:send_after(maps:get(interval_ms, Opts), self(), tick),
            arm_trim(Opts),
            {ok, St};
        false ->
            {ok, St}
    end.

handle_call(Req, From, St) ->
    call(Req, From, upgrade(St)).

call(reclaim_now, _From, St0) ->
    {Agents, St1} = count(St0),
    {Result, St2} = reclaim(manual, Agents, maps:get(gc_min_bytes, maps:get(opts, St1)), St1),
    {reply, Result, St2};
call(stats, _From, St) ->
    {reply, maps:without([opts], St), St};
call(_Req, _From, St) ->
    {reply, {error, unknown_call}, St}.

handle_cast(_Msg, St) ->
    {noreply, St}.

handle_info(Info, St) ->
    info(Info, upgrade(St)).

%% A state map from an older build of this module (a hot code load: there
%% is no appup for it) lacks the keys added since; fill them in, and
%% re-check its options against this build's rules (the timer ceiling is
%% newer than some of them), rather than crash at the next tick or arm.
upgrade(#{opts := Opts} = St) ->
    case is_map_key(last_wall, St)
        andalso map_size(Opts) =:= map_size(defaults()) of
        true ->
            St;
        false ->
            maps:merge(#{followup => none, followups => 0, turnover_arms => 0,
                         last_wall => erlang:system_time(millisecond)},
                       St#{opts := validate(Opts)})
    end.

info(tick, #{opts := Opts} = St0) ->
    _ = erlang:send_after(maps:get(interval_ms, Opts), self(), tick),
    case count(St0) of
        {undefined, St1} ->
            {noreply, St1};
        {N, St1} ->
            Now = erlang:monotonic_time(millisecond),
            {Turnover, St2} = turnover(St1),
            case followup_due(N, Now, St2) of
                {true, St3} ->
                    {noreply, run_followup(N, St3)};
                {false, St3} ->
                    {noreply, maybe_reclaim(N, Turnover, Now, St3)}
            end
    end;
info({followup_deadline, Ref}, #{followup := #{ref := Ref}} = St0) ->
    {Agents, St1} = count(St0),
    {noreply, run_followup(Agents, St1)};
info({followup_deadline, _StaleRef}, St) ->
    {noreply, St};
info(trim, #{opts := Opts} = St) ->
    arm_trim(Opts),
    {_, St1} = trim(St),
    {noreply, St1};
info(_Info, St) ->
    {noreply, St}.

%% The drop rule: a pass when the count has fallen far enough below the peak
%% and min_gap_ms has passed since the last pass; it arms the follow-up.
%% The turnover rule: no pass, but the follow-up is armed, when enough agents
%% registered since the last tick, min_gap_ms has passed since the last pass
%% and no follow-up is pending. It logs one notice line when it arms.
maybe_reclaim(N, Turnover, Now, #{opts := Opts, peak := Peak0, last := Last,
                                  followup := Pending} = St) ->
    Peak = max(Peak0, N),
    GapOk = Last =:= undefined orelse Now - Last >= maps:get(min_gap_ms, Opts),
    case GapOk andalso decide(N, Peak, Opts) =:= reclaim of
        true ->
            {_Result, #{last := T1} = St1} = reclaim(drop, N, maps:get(gc_min_bytes, Opts), St),
            arm_followup(N, T1, St1);
        false when GapOk, Pending =:= none ->
            case storm(Turnover, Peak, Opts) of
                true ->
                    arm_on_turnover(N, Turnover, Now, St#{peak := Peak});
                false ->
                    St#{peak := Peak}
            end;
        false ->
            St#{peak := Peak}
    end.

%% Arms the follow-up for a turnover storm. turnover_arms counts only arms
%% that took effect (followup_ms 0 arms nothing).
arm_on_turnover(N, Turnover, Now, #{turnover_arms := A} = St0) ->
    case arm_followup(N, Now, St0) of
        #{followup := none} = St ->
            St;
        St ->
            logger:notice("gateway memory reclaim: ~p agents registered since the "
                          "last reading (~p connected); follow-up pass armed",
                          [Turnover, N]),
            St#{turnover_arms := A + 1}
    end.

%% @doc A turnover is a storm when at least min_drop agents, and at least
%% drop_fraction of the peak, registered since the last tick.
-spec storm(non_neg_integer(), non_neg_integer(), map()) -> boolean().
storm(Turnover, Peak, #{drop_fraction := F, min_drop := Min}) ->
    Turnover > 0 andalso Turnover >= Min andalso Turnover >= F * Peak.

%% {Registrations since the last tick whose count could be read, State}
%% (a tick whose count_fun fails returns before this, so the next window
%% spans it). A turnover_fun that raises or returns a non-integer counts 0
%% (and does not stop the tick).
turnover(#{opts := #{turnover_fun := F}, last_wall := Since} = St) ->
    Wall = erlang:system_time(millisecond),
    T = try F(Since) of
            X when is_integer(X), X >= 0 -> X;
            _ -> 0
        catch
            _:_ -> 0
        end,
    {T, St#{last_wall := Wall}}.

%% Arms the follow-up after a count-triggered pass or a turnover: a deadline timer at
%% followup_max_ms (or followup_ms when settle_ticks is 0) and the settle
%% watch the ticks feed. A pass the count triggers while a follow-up is
%% pending replaces it (its deadline message is then stale and ignored).
arm_followup(_N, _T0, #{opts := #{followup_ms := 0}} = St) ->
    St#{followup := none};
arm_followup(N, T0, #{opts := Opts} = St) ->
    Deadline = case maps:get(settle_ticks, Opts) of
                   0 -> maps:get(followup_ms, Opts);
                   _ -> max(maps:get(followup_ms, Opts), maps:get(followup_max_ms, Opts))
               end,
    Ref = make_ref(),
    _ = erlang:send_after(Deadline, self(), {followup_deadline, Ref}),
    St#{followup := #{ref => Ref, armed => T0, counts => [N]}}.

%% {Due, State}: feeds the tick's count to a pending follow-up's settle
%% watch and says whether the follow-up runs now.
followup_due(_N, _Now, #{followup := none} = St) ->
    {false, St};
followup_due(N, Now, #{followup := #{armed := T0, counts := Cs0} = F, opts := Opts} = St) ->
    K = maps:get(settle_ticks, Opts),
    Cs = lists:sublist([N | Cs0], K + 1),
    St1 = St#{followup := F#{counts := Cs}},
    Due = K > 0 andalso Now - T0 >= maps:get(followup_ms, Opts)
          andalso settled(Cs, K, maps:get(settle_fraction, Opts)),
    {Due, St1}.

%% @doc Settled: K + 1 readings (the current one and the K before it) of
%% which the highest and lowest differ by at most Fraction of the highest.
-spec settled([non_neg_integer()], non_neg_integer(), number()) -> boolean().
settled(Counts, K, Fraction) when length(Counts) >= K + 1, K > 0 ->
    Hi = lists:max(Counts),
    Hi - lists:min(Counts) =< Fraction * Hi;
settled(_Counts, _K, _Fraction) ->
    false.

%% The follow-up pass. It is not held back by min_gap_ms; it does not move
%% the peak a later drop is measured from except as any pass does.
run_followup(Agents, #{followups := Fs, opts := Opts} = St) ->
    {_Result, St1} = reclaim(followup, Agents, maps:get(gc_min_bytes, Opts), St#{followup := none}),
    St1#{followups := Fs + 1}.

%% @doc reclaim when the count N has fallen far enough below the peak.
-spec decide(non_neg_integer(), non_neg_integer(), map()) -> reclaim | wait.
decide(N, Peak, #{drop_fraction := F, min_drop := Min}) ->
    Drop = Peak - N,
    case Drop >= Min andalso Drop >= F * Peak andalso Drop > 0 of
        true -> reclaim;
        false -> wait
    end.

%% One pass. Trigger is what ran it (drop, followup or manual). Agents is the
%% count just read, or undefined when it could not be read (the peak is then
%% kept as it was).
reclaim(Trigger, Agents, Min, #{opts := Opts, reclaims := R, peak := Peak} = St) ->
    T0 = erlang:monotonic_time(millisecond),
    Anon0 = rss_anon_kb(),
    Self = self(),
    Gcd = length([P || P <- erlang:processes(), P =/= Self, big(P, Min),
                       erlang:garbage_collect(P)]),
    {Trim, St1} = case maps:get(trim, Opts) of
                      true -> trim(St);
                      false -> {disabled, St}
                  end,
    T1 = erlang:monotonic_time(millisecond),
    Result = #{trigger => Trigger, agents => Agents, gc_processes => Gcd, trim => Trim,
               rss_anon_kb_before => Anon0, rss_anon_kb_after => rss_anon_kb(),
               ms => T1 - T0},
    logger:notice("gateway memory reclaim: ~p", [Result]),
    NewPeak = case Agents of
                  undefined -> Peak;
                  N -> N
              end,
    {Result, St1#{peak := NewPeak, last := T1, reclaims := R + 1,
                  last_result := Result}}.

big(P, Min) ->
    case erlang:process_info(P, memory) of
        {memory, M} -> M > Min;
        undefined -> false
    end.

-spec trim(map()) -> {trim_result(), map()}.
trim(#{trims := T} = St) ->
    try yuzu_gw_mem_trim:malloc_trim() of
        Released when is_integer(Released) -> {Released, St#{trims := T + 1}};
        unsupported -> {unsupported, warn_trim(unsupported, St)}
    catch
        error:nif_not_loaded -> {nif_not_loaded, warn_trim(nif_not_loaded, St)}
    end.

warn_trim(_Why, #{trim_warned := true} = St) ->
    St;
warn_trim(Why, St) ->
    logger:notice("gateway memory reclaim: malloc_trim unavailable (~p, ~p); "
                  "garbage collection only", [Why, yuzu_gw_mem_trim:loaded()]),
    St#{trim_warned := true}.

arm_trim(#{trim := false}) -> ok;
arm_trim(#{trim_interval_ms := 0}) -> ok;
arm_trim(#{trim_interval_ms := Ms}) -> _ = erlang:send_after(Ms, self(), trim), ok.

%% {Count, State}; Count is undefined (and count_errors incremented) when the
%% count function raised or did not return a non-negative integer.
count(#{opts := #{count_fun := F}, count_errors := E} = St) ->
    try F() of
        N when is_integer(N), N >= 0 -> {N, St};
        _ -> {undefined, St#{count_errors := E + 1}}
    catch
        _:_ -> {undefined, St#{count_errors := E + 1}}
    end.

registry_count() ->
    case ets:info(?REGISTRY_TABLE, size) of
        undefined -> 0;
        N -> N
    end.

rss_anon_kb() ->
    case file:read_file("/proc/self/status") of
        {ok, B} ->
            case binary:split(B, <<"RssAnon:">>) of
                [_, Rest] ->
                    case string:to_integer(string:trim(Rest, leading)) of
                        {Kb, _} when is_integer(Kb) -> Kb;
                        _ -> undefined
                    end;
                _ -> undefined
            end;
        _ -> undefined
    end.

%% @doc The defaults, overlaid with every valid key of Opts. An invalid value,
%% an unknown key or a non-map is logged and ignored.
-spec validate(term()) -> opts().
validate(Opts) when is_map(Opts) ->
    maps:fold(fun(K, V, Acc) ->
                      case is_map_key(K, Acc) andalso valid(K, V) of
                          true ->
                              Acc#{K := V};
                          false ->
                              logger:warning("gateway memory reclaim: ignoring "
                                             "{mem_reclaim, #{~p => ~p}}; using ~p",
                                             [K, V, maps:get(K, Acc, none)]),
                              Acc
                      end
              end, defaults(), Opts);
validate(Other) ->
    logger:warning("gateway memory reclaim: {mem_reclaim, ~p} is not a map; "
                   "using the defaults", [Other]),
    defaults().

valid(enabled, V) -> is_boolean(V);
valid(trim, V) -> is_boolean(V);
valid(interval_ms, V) -> is_integer(V) andalso V > 0 andalso V =< ?MAX_TIMER_MS;
valid(K, V) when K =:= followup_ms; K =:= followup_max_ms; K =:= trim_interval_ms ->
    is_integer(V) andalso V >= 0 andalso V =< ?MAX_TIMER_MS;
valid(drop_fraction, V) -> is_number(V) andalso V > 0 andalso V =< 1;
valid(settle_fraction, V) -> is_number(V) andalso V >= 0 andalso V =< 1;
valid(count_fun, V) -> is_function(V, 0);
valid(turnover_fun, V) -> is_function(V, 1);
valid(_NonNegInteger, V) -> is_integer(V) andalso V >= 0.
