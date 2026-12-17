# #9972 sweep: per-assertion classification tables (S1 to S5)

Baseline: tests/unit/test_spark_mechanism.cpp at dev 82f558da86 plus the helper commit. Line numbers are baseline lines. Each row: the assertion, the verdict (GUARDED / SAFE / FIXED / HUMAN) and the production file:line behind it. Authored by five parallel readers, then reviewed in governance (see 9972-r3chain-sweep.*.jsonl). Some FIXED rows were later changed in the governance fix round (W6 forced, the handle cycles, W34 noisy branches): the fragment is the record of that.

## Segment S1

# S1 sweep (#9972): baseline lines 32923-33632 (W1, W7, W8, W13, W14, W10a-h, W10f, W10g, E4-2, W16, W34 s1)

Files: S1.cpp (edited full copy), S1.patch (`diff -u tsm_base.cpp sweep/S1.cpp`, verified with `patch -p0 <copy> < S1.patch` and `cmp` against S1.cpp; 9 hunks, no touch outside the segment).

Mechanism facts used (production):
- `on_chain_fire` (spark_registry.cpp:2551-2559): `chain_signals_++` then `note_signal`; `floor_due` (spark_registry_chain.hpp:508-514) returns `now` while a watch has never launched an event verification, so the FIRST foreign signal earns an event verification at the next sweep, not one floor later.
- Event verification re-arms the chain: `want_chain_locked` (spark_registry.cpp:2623-2628) is true for every arming job and every event verification (`snap != 0`).
- Every install increments `chain_installed_total_` and `chain_partial_total_[cause]` (spark_registry.cpp:2965-2968); `install_failed`/`stale` increments at 2918/2930; the hook records (`repoint`/`disarm`/`retire`) are per install (2926-2950 region, `chain_record_locked`).
- `chain_enabled` is false for `root == HKEY_CLASSES_ROOT` or an empty subkey (spark_registry.cpp:2608-2609): no node, no callback, no signal source.
- `debug_counters` snapshot is taken under `mu_` (spark_registry.cpp:~2285-2320) and `on_chain_fire` takes `mu_` before incrementing, so a `chain_signals` read from the SAME snapshot as the counts is self-consistent. Gauges (`chain_nodes_live`, `chain_partial_now`) are derived under `mu_` and a re-arm replaces a chain atomically in `install_chain_locked`.

Totals (rows): GUARDED 7, SAFE ~17, FIXED 9 (W8 control, W13 control, W14, W10g s1, W10g s2, W16, W34 x3), HUMAN 3.

| Baseline line | Assertion | Verdict | Reason |
|---|---|---|---|
| 32939-32945 (W1 chain=false) | `kn->fresh_for == kFreshReads`, `chain_installed_total == 0`, partial sum 0, `worker_stage_calls == 0` | SAFE | `pre chain=false`: `chain_enabled` false, no node, no signal source; counts of a chain-off watch. |
| 32952-32980 (W1 chain=true) | nodes, installed ==1, causes ==1, per-level open/notify ==1, reserve/event/wait/install ==1, record_sequence, `fresh_for == 2` | GUARDED | `if (c.chain_signals != 0) { stop; chain_inconclusive_skip }` at 32952, before every exact read. Hook counts are read after the snapshot (the snapshot-time signal is the one tested); the window is microseconds against a sweep plus worker launch, so left as is. |
| 32981 | `check_establishment_stands` | SAFE | Healthy/covered/no fault/no backend failure: nothing a Same event verification moves. |
| 33005 (W7 control) | `chain_nodes_live == 2` | SAFE | Gauge; a re-arm replaces the chain atomically with the same node count. |
| 33012 (W7) | `REQUIRE(eventually(verify_launched >= 3))` on HKCR | SAFE | HKCR watch has no chain (spark_registry.cpp:2608), so no event verification can absorb a periodic one; lower bound anyway. |
| 33017-33023, 33035-33041 (W7) | `worker_stage_calls == 0`, nodes 0, installed 0, causes 0, `chain_signals == 0`, `kept_stale == 0`, `callbacks_entered == 0` | SAFE | Zero-node chain (HKCR), no signal source (house rule). |
| 33066 (W8) | `chain_nodes_live == 4` | SAFE | Gauge. |
| 33069-33080 (W8, first watch) | causes ==1, sum ==1, per-level open/notify ==1, open ==4 | GUARDED | `if (c.chain_signals != 0) chain_exact_counts_skipped else {exact}` at 33070-33072. |
| 33081 | `check_establishment_stands(h)` | SAFE | as above. |
| 33079 (W8 control) | `st2->count(open) == 3` | FIXED | Hook count of an arm, unguarded. Now `chain_exact_if_quiet(h2, ...)`; hook count taken into `opens2` before; noisy: `opens2 >= 3` and `opens2 <= 3*(1+chain_signals)`. `nodes_live == 3` stays (gauge). |
| 33090-33113 (W13 root) | `worker_stage_calls`, nodes, installed, causes, `chain_signals == 0`, `kept_stale == 0`, `verify_launched == 0` | SAFE | Empty-subkey watch: `chain_enabled` false (2608-2609), zero-node; `verify_launched` is a periodic count nothing shared feeds and is 0 for a never-verified watch. |
| 33131 (W13 control) | `chain_nodes_live == kNodes` | SAFE | Gauge. |
| 33132 (W13 control) | `st->count(open) == kNodes` | FIXED | Hook count of an arm, unguarded (20 ms interval and `watch()` returns after the chain is armed). No harness (a raw mechanism), so the helper cannot be used: inline `counters().chain_signals` read AFTER the hook count, same shape as the helper; noisy: `opens >= kNodes`, `opens <= kNodes*(1+sig)`. |
| 33163 (W14) | `chain_nodes_live == kNodes - 1` | SAFE | Gauge; the injection at open level 3 stays in place, so any re-arm installs the same 3-node chain. |
| 33164 (W14) | `chain_partial_of(denied) == 1` | FIXED | Each install counts its cause (2968): a re-arm earned by a foreign signal adds a second `denied`. Raw mechanism, no harness: `if (c.chain_signals != 0)` on the SAME snapshot (no ordering gap), noisy: `>= 1` and `<= 1 + c.chain_signals`. |
| 33170-33191 (W14 handles) | `after.count <= before.count + 2`, `CHECK(after.count < before.count + 12)` | SAFE | Process handle counts read only after a 400 ms stable window; a re-arm retires the old chain (net zero) and an unsettled reading already takes the inconclusive path. Not a chain-signal-fed count. |
| 33243-33262 (run_w10_stage; W10a b c d e h and W10f section 1) | `chain_partial_of(s.cause)==1`, sum ==1, `installed_total == s.installed`, `nodes_live`, `partial_now`, `count(stage,level) >= 1`, `handles_match` | GUARDED | `if (c.chain_signals != 0) { stop; chain_inconclusive_skip }` at 33248, before every exact read; the stage hook count is a lower bound. Covers all seven stage cases. |
| 33345-33356 (W10f keep, establishment) | `chain_nodes_live == kNodes`; `chain_installed_total == 1` | GUARDED / SAFE | gauge SAFE; installed guarded by `exact0 = sig0 == 0` (33351-33355). |
| 33366-33372 (W10f keep, after throw) | `chain_nodes_live`, `installed_total == 1`, `install_failed == 1`, `partial_now == 1` | GUARDED / SAFE | exact two guarded by `exact1 = exact0 && c.chain_signals == sig0` (33366-33369); gauges SAFE (a signal re-arm's install also throws, cause stays `install_failed`). |
| 33376-33386 (W10f keep, lifted) | `installed_total >= 2` wait; `== 2`, `complete == 2` | SAFE / GUARDED | wait is a lower bound a signal can only satisfy sooner (either install is complete, final nodes check is a gauge); exacts guarded by `exact1 && c.chain_signals == sig0` (33380). |
| 33400-33420 (W10g s1) | `complete == 1`, `partial_sum == 1` | FIXED | Install-by-cause counts, unguarded, and the 30 ms-per-open arm widens the window. Now `chain_exact_if_quiet(h, ...)` over the existing snapshot `c`; noisy: `complete >= 1`, `sum <= 1 + c.chain_signals`. `nodes_live == kNodes` stays (gauge). |
| 33422-33430 (W10g s2) | `budget == 1`, `partial_sum == 1` | FIXED | Same; noisy: `budget >= 1`, `sum <= 1 + c.chain_signals`. `nodes_live == 1` stays (gauge). |
| 33445-33500 (E4-2 s1, s2, s3) | installed_total, installed_partial, nodes 0, partial_now, exhausted/no_wait/install_failed ==1, sum ==1 | SAFE | Every section ends with a zero-node or not-installed chain: no node registered against the chain event, and in s3 the wait is never repointed (install throws before `SetThreadpoolWait`, spark_registry.cpp:2920 vs 2936-2944), so no callback and no signal source. |
| 33515 (W16) | `chain_installed_total == 1` before the park | FIXED | Unguarded establishment read: a foreign signal at establishment earns an immediate (never launched) event verification and a second install. Now `chain_exact_if_quiet` with `installed0` taken first; noisy `installed0 >= 1`. |
| 33514, 33516-33517 (W16) | `chain_nodes_live == 4`, `commit_capture_retry == 0` | SAFE | gauge; the capture retry counter is moved only by a name mismatch, not by a chain signal. |
| 33543-33547 (W16 end) | `chain_nodes_live == 4`, `chain_installed_total >= 2`, `kept_stale == 0`, `faulted_events == 0`, `write_fires` | SAFE | gauge, lower bound, a KEEP-tripwire counter an attempted-chain verification cannot move, and non-chain counts. |
| 33548-33549 (W16 end) | `complete == chain_installed_total`, `partial_sum == chain_installed_total` | HUMAN | See HUMAN 1. |
| 33574-33579 (W34 s1, establishment) | `installed_total == 1`, `record_sequence == [repoint, retire]` | FIXED | Each extra install adds a pair. Counts taken into `c`/`seq` first, then `chain_exact_if_quiet(h, ...)`; noisy: `installed >= 1`, `seq.size() >= 2`. |
| 33587-33597 (W34 s1, degrade) | `installed_total == 2`, `installed_partial == 1`, `exhausted == 1`, `chain_repair_pulls == 1`, `seq == [disarm, retire]` | FIXED | An extra signal re-arm (also exhausted: the injection is in place) adds an install, a partial, a cause count, a pull and a pair. In `chain_exact_if_quiet`; noisy: lower bounds only (`>= 2`, `>= 1`, `>= 1`, `size >= 2`), no sound upper bound for pulls. `nodes_live == 0` and `partial_now == 1` moved ahead of the helper unchanged (gauges, SAFE). |
| 33606-33613 (W34 s1, restore) | `installed_total == 3`, `complete == 2`, `seq == [repoint, retire]` | FIXED | Same; noisy: `>= 3`, `>= 2`, `size >= 2`. `nodes_live == kNodes` and `partial_now == 0` unchanged (gauges, SAFE). |

Own-signal check for the quiet path: W34 and W10f mutate only a VALUE on the target (`write_target`), which signals the target watch, not the ancestor nodes, so `chain_signals == 0` since creation holds on a quiet box (W10f keep already relies on the same). W10g, W8 control, W13 control, W14 and W16's pre-park read make no mutation before the guarded read. On a quiet box every edited site runs the exact checks as written (same values, same CHECKs, only reordered inside a lambda or moved before/after the helper).

## HUMAN items (not edited)

1. W16 end, `chain_partial_of(complete) == chain_installed_total` and `partial_sum == chain_installed_total` (baseline 33548-33549). The case's OWN rename above the key signals the chain (its comment says so), so `chain_signals != 0` on a quiet box and the helper would always skip (a failure under YUZU_R3_REQUIRE_QUIET). The equalities hold for any number of COMPLETE installs, so a foreign signal only breaks them if its event-verification arm lands in the microsecond rename/create gap, an exposure the own signal already shares. Probably acceptable as is; a proper guard needs a count of own signals, which is not derivable here.
2. W16 park capture (baseline 33519-33525): `gate.park_next(false)` parks the NEXT fresh read of ANY probe. A foreign-signal event verification launched between `park_next` and the target's re-arm captures the park instead; the target fire is then converted/deferred behind it. Not an exact-count issue, and the `commit_capture_retry > retry0` wait is a lower bound, but the premise (the parked job is the target's re-arm) is not guaranteed on a shared box. No edit proposed: the repair would be a case redesign.
3. W34 s1 restore wait (baseline 33604): `REQUIRE(eventually(chain_installed_total >= 3))` can be satisfied by a foreign-signal install that already happened in the degrade phase (noisy run only), after which `quiesced(h)` could pass before the lifted re-arm installs and `chain_nodes_live == kNodes` / `partial_now == 0` would fail. Low probability (needs a foreign signal in the degrade window AND the sweeper not yet having launched the target's re-arm). A possible fix is to wait on `installed_total >= 3 && chain_nodes_live == kNodes` (identical on a quiet box); left to the reviewer because it changes a wait.

## Segment S2

# S2 (baseline lines 33633-34248): verdict table

Mechanism cites: spark_registry.cpp `on_chain_fire` 2553 (counts `chain_signals` first, notes debt), event-verification
harvest 3500-3545 (installs, `chain_verify_same`, `stage_resync` ONLY for `event && decided && mode == Target`, which
alone bumps `chain_same_resync` 3539 and `synthetic_fires` 3538), launch count 4790-4800 (`verify_launched` periodic
only, `chain_verify_launched` event). Order caveat for the GUARDED rows: they snapshot `c` then read hook counts; a
signal landing in that microsecond gap cannot have staged a verification (staged one chain floor later), so benign.

| Line | Assertion | Verdict | Reason |
|---|---|---|---|
| 33643 | W35 leg1 `chain_nodes_live == kNodes` | SAFE | a re-arm replaces the chain with the same shape; not a count |
| 33644 | W35 leg1 `st->count(open) == kNodes` right after quiesced | FIXED | event re-arm adds an open set; unguarded. Now `chain_exact_if_quiet` (count read first); noisy: `opens >= kNodes`, `opens <= kNodes*(1+chain_signals)` |
| 33646, 33650 | `verify_launched >= 4` wait / check | SAFE | lower bound on a CONTINUING 20 ms cadence; an absorbed cycle only delays one launch |
| 33653-33663 | open per level / reserve / `chain_installed_total == 1` | GUARDED | `c.chain_signals != 0` -> `chain_exact_counts_skipped` |
| 33664-33665 | `chain_kept_stale == 0`, `nodes_live == kNodes` | SAFE | stale mark is a tripwire not fed by a re-arm that installs a complete chain |
| 33677 | W35 leg2 `nodes_live == 3` | SAFE | replace keeps shape |
| 33682-33692 | opens0 / complete count at establishment | GUARDED | `c_est.chain_signals` (hook count read first), bounded noisy branch |
| 33695 | `verify_launched >= 4` wait | SAFE | as above |
| 33709-33727 | opens, per-level opens | GUARDED | `signals_after`, bounded noisy branch |
| 33726-33727 | `nodes_live == 3`, kept_stale 0 | SAFE | as above |
| 33733-33744 | recommit wait, `nodes_live == 1`, `complete >= 2`, `partial_now == 0` | SAFE | lower bounds / shape; a later event re-arm installs the same one-node shape |
| 33762-33779 | W35 leg3 root-sheltered counts | SAFE | zero-node chain (`chain_nodes_live == 0`, cause root): no signal source |
| 33811-33826 | E4-3 s1 counts | GUARDED | `c.chain_signals != 0` guard |
| 33838-33846 | E4-3 s2 `nodes_live == 1`, `chain_signals >= 1` | SAFE | nodes 1 and 2 registrations refused by injection, so HKCU\Software is not watched; lower bound only |
| 33907-33952 | E4-1 all | SAFE | `pre_chain(...)`: chain off, no signal source |
| 33980 | harvest-Anc `c0.verify_launched == 0` | SAFE | periodic counter at a 60 s interval; event verifications never feed it |
| 33981 | `c0.chain_installed_total >= 1u/0u` | SAFE | lower bound |
| 34001-34003 | Anc `synthetic_fires == c0`, `chain_same_resync == 0`, `recommitted == 0` | SAFE | Ancestor mode never stages a resync (`stage_resync` needs Target, 3516); same shelter is discarded by event and periodic alike |
| 34004 | `faulted_events == 0` | SAFE | not a count |
| 34006-34007 | `chain_verify_same/unverifiable == 0` | GUARDED | `if (quiet)` via `chain_quiet_since_creation` |
| 34010-34016 | installs/hook/complete lower bounds | SAFE | lower bounds (event installs only add) |
| 34018-34020 | installed ==, install ==, partial_sum == | GUARDED | `if (quiet)` |
| 34024-34026 | chain=false `installed == 0`, `nodes_live == 0`, `worker_stage_calls == 0` | SAFE | pre-existing positive control with chain off: no signal source |
| 34064-34071 | keep case exact set | GUARDED | `if (quiet)` |
| 34045, 34073-34074 | `installed >= 1`, `nodes_live == kNodes`, faulted 0 | SAFE | lower bound / shape |
| 34113-34114 | strike Anc `verify_name_undecided == 2`, `strike_faults == 0` | SAFE | the scripted hook supplies exactly 2 blind reads and the wait proves both consumed; an event verification taking one still totals 2, never 3 |
| 34115 | `faulted_events == 0` | SAFE | a streak of 2 is short of the fault whoever consumed the reads |
| 34123-34127 | Anc lower bounds, `chain_same_resync == 0` | SAFE | lower bounds; Ancestor never stages a resync |
| 34128-34131 | Anc installed ==, install == | GUARDED | `if (quiet)` |
| 34156-34157 | strike Tgt `undecided == 2`, no faults | SAFE | as 34113 |
| 34163-34169 | Tgt exact set | GUARDED | `if (quiet)` |
| 34170 | `nodes_live == kNodes` | SAFE | shape |
| 34195-34197 | repair c00 partial shape | SAFE | injection persists, so any (periodic or event) arm is the same denied partial |
| 34207-34211 | `partial_now == 1`, `installed >= 3`, `denied == installed_total`, `complete == 0` | SAFE | every install lands in exactly one cause and the persistent injection makes every arm denied, whoever staged it (`denied == total` holds for any extra event install) |
| 34216-34223 | partial_now wait, complete >= 1, kept_stale | SAFE | lower bounds / waits that periodic cadence alone satisfies |
| 34227-34232 | `synthetic_fires == 0`, `chain_same_resync == 0` | GUARDED | `chain_quiet_since_creation(c)` else skipped |

Totals: FIXED 1, GUARDED 9 groups, SAFE rest, HUMAN 0.

## Segment S3

# S3 sweep table (baseline lines 34249-35243, 13 TEST_CASEs)

Result: 1 FIXED (W4 launch upper bound made a delta from c0, one hunk), 1 GUARDED, the rest SAFE, plus one HUMAN group (7 setup waits). Patch: `diff -u tsm_base.cpp sweep/S3.cpp`, one hunk at baseline line 34616.

Mechanism facts used (production, agents/core/src):
- spark_registry.cpp:2553-2560 on_chain_fire: chain_signals++ then note_signal. spark_registry_chain.hpp:521: a signal while debt is owed only does ++gen, NO restamp, so extra signals never add a launch before the floor.
- spark_registry.cpp:4797-4799 + spark_registry_chain.hpp:508-514 floor_due: every event launch of ONE watch is >= one chain floor after the previous one, whatever fed the debt. Upper bounds on launches per time are therefore signal-proof.
- spark_registry.cpp:3538-3539: chain_same_resync and synthetic_fires move together under mu_ (the only other synthetic source, 3153, is the own-state needs_resync/appearance path).
- spark_registry.cpp:2912-2920 / 2965: an install that throws at its entry returns before chain_installed_total++, so with `throw_at(install)` the total is frozen by construction.
- spark_registry.cpp:2938-2947: chain wait is a single one-shot wait, repointed only at install. With the wait injection refused (W10c) there is no signal source at all.
- quiesced() (test line 26987) waits for workers == 0 and sleeps 150 ms, but NOT for owed debt, so a pre-c0 signal can still own a pending verification at c0. Where that matters I checked that the pending verification is the SAME verification the case drives (the gate/hook arms before the case's own signal, and one watch has one probe at a time), so the case premise holds with either feed.

| Baseline line | Assertion | Verdict | Reason |
|---|---|---|---|
| 34301 | row 10 `chain_debt_owed_now == 1` | SAFE | 30 s floor from the anchor launch (set at 34262); a foreign signal on an owed debt is ++gen only (chain.hpp:521); the setup waits at 34269-34280 are already the #9746 skip. |
| 34302-34306 | row 10 `chain_verify_same/unverifiable/same_resync/verify_launched/refused == c0.x` | SAFE | Debt owed for the whole case and floor 30 s (case lasts ms): no event verification can launch after c0 whatever feeds the debt (chain.hpp:508-521). Anchor/Sibling setup skew is covered by the existing `signals_seen >= 2` skip. |
| 34307-34308 | row 10 `installed_total >=`, `nodes_live == kNodes` | SAFE | lower bound / chain shape, nothing shared moves it. |
| 34463-34467 | W2 off section, `chain_signals == 0`, launched 0, resync 0 | SAFE | interval 0 = chain off, `chain_nodes_live == 0`, zero-node chain: no signal source. |
| 34491-34494 | W2 round waits (`same_resync > base`, `fired > fired0`, `debt == 0`) | SAFE | lower-bound / relative waits; extra signals only add resyncs. |
| 34501 | W2 `verify_launched == 0` | SAFE | interval 86400 s: no periodic launch; event launches count in chain_verify_launched only (spark_registry.cpp:4790-4799). |
| 34502-34503 | W2 `chain_verify_launched >= 2`, `chain_signals >= 2` | SAFE | lower bounds; each round's resync is a separate decided harvest, hence a separate launch and signal. |
| 34527 | W3 off section `chain_verify_launched == 0` | SAFE | `chain=false`: zero-node chain, no signal source. |
| 34549-34551 | W3 fault reason Moved, `chain_verify_launched >= 1`, `verify_launched == 0` | SAFE | lower bound; a foreign-owed verification parked on the same closed gate reads the same moved path; no periodic cadence. |
| 34610 | W4 `notifications_consumed == c0.x` | SAFE | the target's own notification, nothing shared feeds it (stated at the case). |
| 34613-34616 | W4 `same_resync >= 1`, `fired delta == resync delta`, `launched >= 3` | SAFE | equality: resync and its synthetic Fired are the same events whoever signalled (spark_registry.cpp 3538-3540); residual is a microsecond window between the `c` read and `h.fired()` only after debt==0 and quiesced. |
| 34616 | W4 `chain_verify_launched <= churn_ms/200 + 6` | FIXED | was an ABSOLUTE count: slack 6 had to absorb pre-case foreign launches (about set-up ms/200), in-churn launches (<= churn_ms/200 + 1) and the drain (1-2). Now `c.chain_verify_launched - c0.chain_verify_launched <= churn_ms/200 + 6` (+ 2-line comment): c0 is 0 on a quiet box so identical there; floor spacing (chain.hpp:508) still bounds the churn window, M10 (floor from interval or zero) still fails it. Types: both uint64_t, unsigned subtraction of a monotonic counter. |
| 34617-34621 | W4 `probe_launched - chain_verify_launched` delta, admission counters, `verify_launched == 0` | SAFE | an event launch bumps both counters under one lock (4782/4799); ordinary launches need a target fire or re-arm, which a chain-node signal never causes; admission counters belong to the ordinary lane. |
| 34628 | W4 window 2 `notifications_consumed == c0 + 1` | SAFE | nothing shared feeds it. |
| 34663 | W5 s1 `c0.chain_verify_launched == 0` | SAFE | `verify_lane_fail_launch` refuses every launch; chain_verify_launched counts only a Launched status (4797-4805). |
| 34669-34674 | W5 s1 `verify_admission_rejected >`, `probe_*` equalities, `chain_verify_launched == 0`, `same_resync == 0`, `debt == 1` | SAFE | no verification can complete while the lane refuses, so no signal can settle debt or stage a resync; ordinary admission counters untouched by event refusals (spark_registry.cpp:4712). |
| 34679 | W5 s1 `chain_verify_launched >= 1` | SAFE | lower bound. |
| 34705 | W5 s2 `same_resync >= 12`, `verify_workers_active > 2` | SAFE | lower bound / lane-cap invariant. |
| 34711-34717 | W5 s2 `probe_*` equality, `admission_attempts == 0` per key | SAFE | ordinary-lane counters, nothing shared feeds them. |
| 34759-34760 | W17 `debt == 1`, `same_resync == c0.same_resync` | SAFE | the verification parked by `park_next` is the one converted; foreign signal just before the park owns the same pending verification (one probe per watch), after the park it is ++gen on an owed debt. Fire conversion keeps the debt (void, not settle). |
| 34766 | W17 `chain_verify_launched == launched_at_park` after 600 ms | SAFE | window (about 0.7-0.9 s total) is shorter than the 1500 ms floor, which is anchored at the converted launch (chain.hpp:508, void_snapshot restamps); baseline is read AT the park, not after quiesced. |
| 34770-34771 | W17 `same_resync >= 1`, `chain_verify_launched >= 2` | SAFE | lower bounds. |
| 34805-34809 | W18 `debt == 1`, `same_resync == c0.same_resync`, `installed_total > c0`, nodes, faulted | SAFE | the scripted strike is consumed by the FIRST held-name read after the push, whichever signal staged it (disclosed residual: a foreign verification whose name read lands in the microsecond gap between the c0 read and `names.push` would decide Same first); a strike settles nothing (spark_registry.cpp:3517-3519) and the deciding one is a floor later (1.5 s, window is 0.2 s). Lower bound for installs. |
| 34812-34816 | W18 `same_resync >= c0+1`, `starts.size() >= 3`, `starts[2]-starts[1] >= 1400ms` | SAFE | lower bounds; any two event launches are >= floor apart, so extra foreign launches shift the indexes but keep every adjacent pair >= 1400 ms; foreign signals cause no ordinary probe starts. |
| 34843-34849 | W19 Ancestor `launched >= 1`, `same_resync == 0`, `synthetic_fires == c0`, `installed > c0`, `verify_ancestor_recommitted == 0` | SAFE | an Ancestor watch stages no resync (spark_registry.cpp:3509 `w.mode == Target`) and a foreign signal cannot move the shelter or appear the target, so no recommit/appearance synthetic; lower bounds elsewhere. |
| 34865 | W19 Target `synthetic delta == same_resync delta` | SAFE | both move in one lock hold (3538-3539); the other synthetic source (3153) needs own-state needs_resync. |
| 34902-34914 | W36 `probe_backend_failed > c0`, fault reason, `installed > c0`, `chain_kept_stale == c0`, `same_resync >= 1`, `launched >= 2` | SAFE | lower bounds; `chain_kept_stale` increments only for a NotAttempted (no-chain) job (spark_registry.cpp:2922-2932), which an event verification never is (an event job always wants the chain; the NotAttempted job is the periodic verification of a complete-chain watch, `periodic_wants_chain` false, which interval 86400 s never runs). |
| 34939 | E4-2 s1 `c0.chain_nodes_live == kNodes` | SAFE | chain shape before injection; any foreign-fed re-arm installs the same complete chain. |
| 34949-34952 | E4-2 s1 `nodes_live == 0`, `partial_now == 1`, `exhausted >= 1`, `installed > c0` | SAFE | the reserve throw is persistent until `clear_injections` (32654), so every event verification installs an empty exhausted chain: same end state however many; the wait is then disarmed (2944-2946), no later signal can reach it. |
| 34961-34970 | E4-2 s1 install order `[disarm, retire]` | GUARDED | existing hand guard `c0.chain_signals != 0 || signals_total > 1` with the hook record read before the signal count (#9746). Left as is. |
| 34980-34985 | E4-2 s1 repair order `[repoint, retire]`, `nodes_live == kNodes` | SAFE | after `debt == 0` + quiesced the empty chain has a disarmed wait: no signal can be owed or pending. Any later install is also `[repoint, retire]` and `seq[0..1]` is the first. |
| 35008-35010 | E4-2 s2 `debt == 1`, `nodes_live == kNodes`, `install_failed >= 1` | SAFE | install throws at its entry on every call (persistent hook), so no signal can settle the debt; the watch's own chain is kept. |
| 35011 | E4-2 s2 `chain_installed_total == c0.x` | SAFE | exact on an install count, but frozen by construction: the entry throw returns before `chain_installed_total++` (spark_registry.cpp:2911-2921 vs 2965); no other increment site. Disclosed residual: an install by a foreign verification in the microsecond gap between the c0 read and `throw_at(install)`. |
| 35013-35014 | E4-2 s2 `launched - launched0 <= ms/200 + 2`, `>= 2` | SAFE | upper bound is the floor spacing (chain.hpp:508), independent of signal source; lower bound. |
| 35020-35022 | E4-2 s2 `installed > c0`, `partial_now == 0`, nodes | SAFE | lower bound / end state after the injection is lifted. |
| 35043-35045 | W10c `partial_of(no_wait) == 1`, nodes, `partial_now == 1` | SAFE | the wait injection leaves NO TP_WAIT (`has_wait=false`): zero signal source, so the install count by cause is exactly the establishment's. |
| 35052-35055 | W10c `nodes_live`, `partial_of(complete) >= 1`, `notifications_consumed == c0`, faulted | SAFE | lower bound; target notification not fed by chain nodes. |
| 35180-35188 | W33 `chain_signals > c0`, `chain_verify_launched > c0`, `sweep_pass_failed == c0`, nodes | SAFE | lower bounds (strictly greater than a pre-signal baseline) and a counter nothing shared feeds. The barrier loop already retries for a consumed one-shot wait. |
| 35208-35216 | W15 s1 `exhausted >= 6`, `sweep_pass_failed == 0`, `partial_now == 1` | SAFE | lower bound; the chain is empty and deaf (disarmed wait); sweep failures are not signal-fed. |
| 35231 | W15 s2 `sweep_pass_failed == 1` | SAFE | the hook throws only on its first call (`thrown->exchange`); a signal nudge cannot add a throw. |

## HUMAN (not edited)

One group, 34487-34488 (W2 round `gate.parked() >= round`), 34545 (W3 `gate.parked() >= 1`), 34749 (W17 `gate.parked() >= 1`), 34800-34801 (W18 `chain_verify_unverifiable >= 1`), 34896 (W36 `gate.parked() >= 1`), 34943 / 34998 (E4-2 `same_resync > c0`): setup waits that depend on the case's OWN change reaching the chain wait. The wait is one-shot (spark_registry.cpp:2938-2947): a foreign signal that consumed it in the few milliseconds before the case's change (until the foreign-owed verification's install repoints it) can make the case's own signal not deliver. When the foreign-owed verification launches after the gate/park arms it parks or strikes in the case's place and the wait is satisfied (so most orderings pass); the window that starves is a foreign verification already launched but not yet installed. W33 handles this with its retry loop, `sibling_change_signalled` for the sibling cases; the six waits above have no retry. A skip-on-timeout like the CH-2 pattern needs an upper bound on the case's OWN signal count that I cannot prove per case (rename away/back, a re-created key and a sibling add can each fire different chain nodes), and a wrong bound turns a real M3-class failure into a skip. Residual probability is a window of milliseconds per foreign signal; I recommend leaving it unless a CI failure shows it, then wrapping the specific wait with `if (!eventually(...)) { const auto sig = h.counters().chain_signals; h.engine.stop(); if (sig > own_max) chain_inconclusive_skip(...); FAIL(...); }` with `own_max` chosen by a human who runs the rig.

## Segment S4

# S4 (baseline 35244-36338): per-assertion verdicts (#9972)

Mechanism refs (agents/core/src): `on_chain_fire` spark_registry.cpp:2553 (chain_signals++ then debt); event verification re-arms the chain (`want_chain_locked` ~2610, `snap != 0`); `install_chain_locked` 2901 (REPLACE vs KEEP, chain_installed_total 2965, kept_stale 2929); harvest 3502-3540 (chain_same_resync 3539); `chain_due_locked` 4208 (starvation); `expected_nodes` spark_registry_chain.hpp:259 (0 for a root hold: zero-node chain, no signal source).

| Line | Assertion | Verdict | Reason |
|---|---|---|---|
| 35254 | W21 ctl `quarantined_total == 0` after stop | HUMAN | Only a verification IN FLIGHT at the stop instant is quarantined (2134, 2508), and one can exist only after a counted signal, so it is signal-fed. Window is milliseconds (no gate, worker finishes at once). Guarding needs `h.counters()` AFTER `h.engine.stop()` (no existing case does that; unverified on MSVC here), so not edited. |
| 35272 | W21 stop `quarantined_total >= 1` | SAFE | lower bound |
| 35301 | `probe_discarded > c0.probe_discarded` wait | SAFE | lower bound |
| 35303 | W21 unwatch `chain_installed_total == c0.chain_installed_total` | SAFE | c0 is read with the ONE job of the only watch parked on the gate; installs happen only at a live watch's commit/harvest (3065, 3502), nothing can harvest while the job is parked, and after unwatch the watch is gone. A signal only adds debt (on_chain_fire does not install). |
| 35304 | `chain_nodes_live == 0` | SAFE | state after unwatch |
| 35330 | W35 `chain_installed_total == 1` | SAFE | root-sheltered watch: zero-node chain, no signal source (`expected_nodes(0)`; target is `<top>\X`, no HKCU\Software node). NOTE (not a chain signal, not edited): a foreign top-level HKCU create fires the root watch itself and the re-arm installs another zero-node chain (the same exposure `kRootQuietBound` exists for); `chain_signals` cannot see it. |
| 35332 | `verify_launched >= 4` wait | SAFE | lower bound, interval 20 ms repeats; no event verification can absorb a periodic one (zero nodes, no debt) |
| 35336-35340 | install == 1 + verify_launched, root cause == installed, worker_stage_calls 0, nodes_live 0, partial_now 0 | SAFE | zero-node chain, as above |
| 35385 | W6(a) `chain_kept_stale - c0 <= 2` | SAFE | upper bound with slack; a shared signal turns a KEEP into an event-verification REPLACE (never counts), cannot add an episode |
| 35386, 35390 | `chain_nodes_live == 2*kNodes`, handles1 <= handles0 + 2 | SAFE | settled state after `quiesced`; an extra re-arm replaces a complete chain with a complete chain, handle count read via `stable_handle_count` |
| 35443 | W6(b/c) `chain_kept_stale - c0 == 1` (change) | FIXED | exact 1 requires the parked job to be the PERIODIC verification (carries no chain, KEEP). A shared signal makes it (or absorbs it into) an EVENT verification (carries a chain, REPLACE, count 0). Now `chain_exact_if_quiet(h, ..., [&]{ CHECK(kept_stale == 1); })` with the delta taken to a local first; no noisy branch (nothing sound). Quiet path identical. |
| 35445 | W6 positive control `chain_kept_stale == c0` | SAFE | nothing changed, so a KEEP never trips (nodes == expected) and an event REPLACE never counts; no signal can raise it |
| 35446 | `chain_nodes_live == kNodes` | SAFE | state |
| 35491, 35497, 35504, 35511, 35527 | E2-1 lower-bound waits (refused >= 2/1, attempts >= 2, probe_launched > launched0, same_resync > c0 wait) | SAFE | lower bounds |
| 35507, 35528 | `chain_debt_owed_now == 1` | SAFE | the lane refuses every event launch from construction (`verify_lane_fail_launch`), so nothing can settle the debt; a signal only keeps it owed |
| 35508 | `chain_same_resync == c0.chain_same_resync` | SAFE | resync needs a LAUNCHED, decided event verification (3539); the lane refuses every launch since harness creation, and the conversion is a re-arm (no resync). Any signal only adds refusals. |
| 35512, 35530 | `chain_debt_owed_now == 0` waits (20 s) | SAFE | settles at the next event verification (floor 200 ms) |
| 35628, 35625, 35634 | starvation: waits, `owed_now >= 1` | SAFE | lower bounds / waits |
| 35663, 35685, 35692 | `chain_debt_starved == starved0 + 1`, `== after_first + 1` | SAFE | while the lane is full every X watch has an outstanding event verification (ineligible: `chain_due_locked` clears the episode and returns), so only Y can latch; a signal gives Y more debt inside the SAME episode (flag latched until its launch/settle). Gate opens only in `release_lane`, which drains in ms (starvation needs 3 floors). |
| 35655, 35664, 35673, 35682, 35704 | `warns_claimed_chain_debt_starved` exact | SAFE | claims are per watch and per hold-off; only Y stages the DebtStarved warn (as above) |
| 35660, 35667, 35672 | `warns_suppressed_holdoff` (`>`, ==held over 500 ms) | SAFE | no other warn kind is staged without a degrade; the == is "not per sweep" over a 500 ms window with no new staging |
| 35764 | W9a `chain_nodes_live == 3/4` | SAFE | state |
| 35767-35772 | W9a install counts by cause | GUARDED | `c.chain_signals != 0` -> `chain_exact_counts_skipped` |
| 35773 | `chain_partial_now == 1/0` | SAFE | state |
| 35791-35792 | `first_fault_reason == moved`, `chain_verify_launched >= 1` | SAFE | an event verification parked before the rename reads the path after the release, so it sees the same re-created different key; lower bound |
| 35793 | `verify_launched == 0` | SAFE | interval 86400 s: no periodic is ever due; event verifications count in chain_verify_launched only |
| 35827-35828 | W9b `chain_nodes_live == 2`, `partial_now == 1` | SAFE | state |
| 35831-35834 | W9b `chain_partial_of(denied_pair) == 1` | GUARDED | `c0.chain_signals != 0` |
| 35838 | `verify_lost + verify_name_lost >= 1` | SAFE | lower bound |
| 35841 | W9b quiet window `quiet_window(h, 700ms, c0.chain_signals)` | FIXED | baseline c0 is taken AFTER `quiesced`; a signal counted before c0 earns an event verification up to one floor later, inside the 700 ms window, which reads the path and detects the rename (false red on armed_faulted/faulted_events/all_notification). Now since creation (`0`), the `chain_quiet_since_creation` idiom. Quiet box: c0.chain_signals == 0, identical. |
| 35847-35849 | W9b quiet-window checks | GUARDED | by the window above (skip via `chain_inconclusive_skip`) |
| 35873-35879 | W31 nodes_live/partial_now state; `chain_partial_sum(c0) == 1` | SAFE / GUARDED | state; install count guarded by `c0.chain_signals != 0` |
| 35883 | `verify_lost + verify_name_lost >= 1` | SAFE | lower bound |
| 35886 | W31 quiet window | FIXED | same as 35841 |
| 35892-35894 | W31 quiet-window checks | GUARDED | by the window |
| 35919 | W11 `chain_nodes_live == 2` | SAFE | state |
| 35922-35924 | W11 section 1 waits, `first_fault_reason == repointed` | SAFE | any verification that sees the link reads the same re-pointed target |
| 35927 | W11 quiet window | FIXED | same as 35841 |
| 35933-35935 | W11 quiet-window checks | GUARDED | by the window |
| 36261-36263 | W9c nodes_live; `chain_partial_of(top_unreadable/complete)` exact | SAFE | the chain nodes are the scratch hive mount key and `A` under HKU `Yuzu_r3_<pid>_<salt>`: no HKCU\Software node, nothing else writes that salted hive, so no foreign signal source |
| 36267-36268 | `chain_signals > signals0`, `chain_verify_launched >= 1` | SAFE | lower bounds |
| 36310-36311 | W20a `nodes_live == 6`, `chain_partial_of(complete) == 3` | SAFE | scratch hive, as above |
| 36317-36322 | `root >= 3`, `nodes_live == 0`, `exhausted == 0`, `owed_now == 0` wait | SAFE | scratch hive; lower bound; waits |
| 36325-36326 | chain off: `nodes_live == 0`, `chain_installed_total == 0` | SAFE | `chain = false`: no job carries a chain (`chain_enabled`), no node, no signal |
| 36328-36335 | `armed_faulted == 0`, `all_notification`, `nodes_live == 6` | SAFE | state / waits |

Totals: GUARDED 8 rows (3 quiet-window check rows + 5 existing guards, now correct), SAFE the rest, FIXED 4 (W6 forced count, three quiet windows), HUMAN 1 (35254) plus one observation (35330 root fire).

## Segment S5

# S5 (baseline 36339 to 37336, the last [r3chain] case before `#endif // _WIN32`)

Verdicts: G = GUARDED, S = SAFE, F = FIXED, H = HUMAN. Line numbers are the BASELINE (tsm_base.cpp).
Mechanism cites: spark_registry.cpp `on_chain_fire` 2553 (chain_signals first, debt noted), `install_chain_locked` 2901-3012
(retire/repoint hooks + `chain_installed_total` in ONE mu_ hold; pull at 2984), `reconcile_probe_launches_locked` 4781-4801
(`verify_launched` only for `pl.verify && !pl.event`; event launches go to `chain_verify_launched`), `note_signal` /
`floor_due` spark_registry_chain.hpp 508-526 (a signal's launch is never earlier than last_launch_at + floor).

| Line | Assertion | V | Reason |
|---|---|---|---|
| 36365 | W20b `chain_nodes_live == 6` | S | Hive is the case's own scratch hive under HKU: every chain node is inside it, no HKCU\Software node, no shared signal source. The count is structural anyway (replace-install keeps the node count). |
| 36374-36388 | W20b waits on `chain_partial_total[root] >= 1 \|\| faulted`, `all_notification`, `armed_faulted == 0` | S | Lower bounds / health state; own scratch hive (above). |
| 36405-36412 | seed positive: `chain_nodes_live`, `chain_partial_now == 0`, `partial_of(complete) == 1`, `partial_sum == 1` | G | `c.chain_signals != 0` -> `chain_inconclusive_skip` on the same snapshot `c` (read before the signal check). |
| 36413 | seed positive `check_establishment_stands` | S | health only (all_notification, armed_faulted, faulted_events, probe_backend_failed, sweep_pass_failed): none is fed by a signal-earned verification. |
| 36419-36423 | seed control, interval 0: `chain_nodes_live == 0`, `installed_total == 0`, `partial_sum == 0`, `chain_signals == 0` | S | Zero-node chain (interval 0 = chain off, one switch): no registration, so no signal source. |
| 36476 | E2-12 `eventually(chain_verify_launched >= 1)` | S | Lower bound; any signal (own or shared) only helps. |
| 36479 | E2-12 `REQUIRE(eventually(chain_debt_owed_now == 0, kDeafBound))` setup wait | F | Row-10-style setup wait: a shared signal landing after the anchoring launch re-owes the debt for the 4 s floor, bound is only 8 s. Now on timeout: read `chain_signals`, `mech->stop()`, skip when `>= 2` (own = ONE, the Anchor sibling), else FAIL with the signal count. Quiet path (signals < 2) still fails exactly as before. |
| 36494-36505 | E2-12 window loop / `CHECK_FALSE(launched_early)` | S | The floor is the property under test: `floor_due` (chain.hpp 508) never launches an event verification before `last_launch_at + floor` whatever fed the debt; `launched0` is read after the launch the window is measured from. A window already spent has its own skip (`window_iterations < 3`). |
| 36506 | E2-12 `recovery_calls >= 3` | S | Lower bound on the sink's own calls. |
| 36509 | E2-12 `eventually(chain_verify_launched > launched0, 20s)` | S | Lower bound. |
| 36510 | E2-12 `eventually(chain_debt_owed_now == 0, 20s)` | S | 20 s is five floors; starving it needs repeated shared signals each landing inside the few-ms launch-to-harvest window. Not wrapped (brief: no skip unless the wait can really be absorbed). |
| 36600-36648 | W24 (a),(b),(c): `warns_claimed_*`, `warns_suppressed_holdoff`, `names.reads`, `log_calls`, `faulted_events` | S | `pre_chain(...)` = chain off (zero-node): no signal source; warns counted are the sampled verification's alone. |
| 36682-36684 | stamps s1: `warns_claimed_chain_partial == 1`, `warns_claimed_undecided == 1`, `suppressed >= 1` | S | Chain ON, but each kind is claimed at most once for the whole case (`kNeverElapses` hold-off, distinct stamps), so an extra event verification (extra install, extra held reads) can only be held off, never claimed again; the lower bounds are lower bounds. |
| 36706, 36714-36715 | stamps s2: `partial_of(denied) >= 1`, `warns_claimed_chain_partial >= 1`, warn text | S | Lower bounds; the text is of the injected cause, which every re-arm repeats. |
| 36745-36746 | handle cycles: `st->count(retire) == c.chain_installed_total`, `count(repoint) == ...` | F | Hook tallies and `chain_installed_total` are bumped in ONE mu_ hold per install (2943-2965) so the equality holds under any number of shared-signal installs, but the old code read `c` first and the hook tallies after: an install landing between the two reads (earned by a shared signal after `quiesced`) fails it. Now tallies first, then `c`, then `chain_exact_if_quiet`; exact on quiet runs (identical), noisy branch keeps `retired <= installed`, `repointed <= installed` (the records precede the count and `c` is read last, so a signal cannot break it). |
| 36744 | handle cycles `chain_nodes_live == kNodes` | S | A replace-install keeps the node count; read under mu_ in `c`. |
| 36759 | handle cycles `after <= before + 4` | S | Process handle count with a settled reading and four handles of slack; an extra install is transient (retired off-lock) and settles. |
| 36740 | handle cycles `eventually(chain_installed_total > installs)` | S | Lower bound. |
| 36804, 36808-36817 | prompt repair: `chain_repair_pulls == 0` (first install), `>= 1` wait, repair-complete wait | S | A pull needs a TRANSIENT partial replacing a non-partial chain (2984); before `degrade()` a shared-signal install is complete -> complete. Waits are lower bounds; a shared event verification also re-arms the chain, so it repairs too. |
| 36828 | prompt repair s1 `chain_repair_pulls == 1` | S | Once per partial episode (`!is_partial(previous_cause)`); the episode only ends when a COMPLETE chain installs, which cannot happen while the degrade is on, so a shared install under the degrade is partial -> partial and pulls nothing. After `lift()` complete -> complete. |
| 36847-36859 | prompt repair s2 `verify_launched >= verify0 + 1` wait | G | Existing #9746 fix: timeout path reads `chain_signals`, stops, skips when nonzero else FAIL. |
| 36863-36866 | prompt repair s2 window guard | G | `c.chain_signals != signals0` -> skip (over-guarded: the checks below do not need it, see next rows). |
| 36867-36869 | prompt repair s2 `pulls == 1`, `verify_launched == verify0 + 1`, `partial_now == 1` | G / S | Behind the window guard; independently SAFE: pulls as above, `verify_launched` counts periodic launches only (4790) and interval is 86400 s, `partial_now` is a gauge and the degrade stays on for every re-arm. |
| 36879-36881 | prompt repair s3 `pulls == 0`, `verify_launched == verify0`, `partial_of(denied) >= 1` | S | `denied` is permanent (never pulled, 2984), a shared install repeats the same cause; `verify_launched` cannot be fed by event verifications; lower bound for denied. |
| 36927 | unnamed strike `(commit_name_missing >= 1) == unnamed` | S | Commits only (target re-arm / establishment); a shared event verification is not a commit. |
| 36937-36946 | unnamed strike `chain_verify_same == (unnamed ? 0 : same_before_rename)` | G | Existing #9746: `same_before_rename` read while the case's verification is parked (the watch is Pending, so no second verification of THIS watch can decide in between) and `chain_exact_counts_skipped` for the named variant. Left as is. |
| 36948-36952 | unnamed strike `chain_unnamed_strikes >= 1`, `verify_unverifiable >= 1`; named `strikes == 0`, `lost >= 1` | S | Lower bounds; named watch has `committed_name` set so no conversion can be fed (3419). |
| 36946 (unnamed arm) | `chain_verify_same == 0` on the unnamed variant | H | Sound unless >= 2 shared signals precede the park and walk the unnamed watch through a whole strike ladder (-> fault -> retry commit records a name, since `fail_fresh` is already false) before the rename; then a legitimate Same before the rename would fail the unnamed arm. Needs two shared signals >= 200 ms apart in the few ms to s before the rename: judged too unlikely to touch. A `chain_signals`-based guard cannot be written soundly here: `rename_a_away()` itself renames a child of chain node `Software\<salt>`, so the case's own signal count is 1 or 2 depending on whether the one-shot wait was re-armed. |
| 36991-36996 | unnamed periodic control (`verify_launched >= 3`, `verify_undecided == 0`, strikes == 0, `verify_strike_faults == 0`) | S | `pre_chain` = chain off: no event verification exists, no signal source. |
| 37012-37019 | named same: `commit_name_missing == 0`, `chain_verify_same >= 1`, debt wait, `unnamed_strikes == 0`, `verify_strike_faults == 0`, `faulted_events == 0` | S | Lower bound / structural; a named watch cannot take an unnamed conversion; the 8 s debt wait has a 200 ms floor, so a re-owed debt re-settles in ~one floor (starving needs a continuous stream). |
| 37072-37141 | unnamed bound: `require_or_inconclusive` waits, variant 3 pre-count guard | F | Baseline `sig_base` was read after `quiesced`; a signal counted before it earns an event verification inside the case (an extra strike, a shorter ladder, `chain_unnamed_strikes` can end at 2) that the `> sig_base + 1` guard could not see. Now `sig_base = 0` (since creation): own signal is the one `add_sibling("S1")`, so `> 1` is another job's. Quiet box: `chain_signals` is 0 before S1, so identical to today. |
| 37099, 37101 | unnamed bound variant 3 `chain_unnamed_strikes == 0` / `>= 1` | S | `== 0` is read while `fail_fresh` is still true, so no conversion can happen (only genuine undecided strikes); `>= 1` lower bound. |
| 37121, 37125 | variant 1 `verify_launched >= periodic_at_first + 3`; `eventually(verify_strike_faults >= 1, 300ms)` | S | Lower bounds; the fault is counted in the pass that counts the third conversion. |
| 37145-37157 | unnamed bound window guard + `verify_strike_faults == 1`, `unnamed_strikes <= 3 / == 3 / == 2`, `chain_verify_same >= 1`, `debt == 0` | F (guard baseline) | Guard was `c.chain_signals > signals0 + 1` with `signals0` read just before S1; now `signals0 = 0` (since creation). `c` is one snapshot read before the guard (order rule satisfied). |
| 37175-37181 | depth-1 s1 (`HKCU\Software`, one component): hook counts 0, `installed_total >= 1`, `nodes_live == 0`, `partial_now == 0`, `partial_of(complete) >= 1` | S | Zero-node chain: no signal source; a shared write to the target itself only adds re-arms, and every count is a lower bound or structural. |
| 37191-37199 | depth-1 s2 `events` | G | Existing #9746 pattern (events first, signals after; noisy bounds `events <= 1 + signals`). |
| 37192 | depth-1 s2 `st->count(wait) == 1` | S | The wait is created once per watch; a second arm adds none (the rationale is the case's own comment), so no shared signal changes it. |
| 37245 | CH-2 install throw `eventually(partial_of(install_failed) >= 1)` | S | Lower bound. |
| 37251 | CH-2 `chain_debt_owed_now > 0` after 800 ms | S | A shared signal only adds debt; with every install throwing nothing settles. |
| 37253 | CH-2 `eventually(chain_debt_owed_now == 0, 20s)` | S | Floor 200 ms: a re-owed debt re-settles in ~a floor. |
| 37255 | CH-2 `chain_verify_launched >= c0 + 2` | S | Lower bound against a baseline read before the signals; shared signals can only add launches (own: the failed verification, then the retry). |
| 37256 | CH-2 `sweep_pass_failed == c0.sweep_pass_failed` | S | A failure counter, not fed by a signal. |
| 37257 | CH-2 `chain_same_resync >= c0 + 1` | S | Lower bound. |
| 37258 | CH-2 `faulted_events == 0` | S | Throwing install degrades, never faults. |
| 37296-37318 | CH-8 `parked >= 1`, `sweep_pass_failed == passes0`, `armed_faulted == 0`, `faulted_events == 0`, `REQUIRE(returned)` | S | Whichever install parks first (own re-arm or a shared event verification's) satisfies the barrier; the rest are failure counters / health. |
| 37317 | CH-8 `!reached -> chain_inconclusive_skip` | G | Existing: the stale callback barrier skips when a shared signal took the one-shot wait. |
| 37329-37334 | tally report case | S | No chain assertion. |

Counts: G 7, S 38 (rows folded where they share a reason), F 4 rows (3 edits: E2-12 setup wait, handle-cycle hook tallies, unnamed-episode baselines which is two code lines), H 1.

Edits (S5.patch): 3 hunks plus the two baseline lines of the unnamed-episode case.
