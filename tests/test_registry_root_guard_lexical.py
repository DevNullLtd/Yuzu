#!/usr/bin/env python3
"""Static lexical gate over the two hive pseudo-handle guards of the Registry mechanism
(#7877 Registry R2, D17; measured cause in docs/spark-flip-gate.md and the R2 rig record), the verification
lane's order, and the ancestor event chain's source-text pins (#7877 R3 PR-A).

Numbering. The numbered paragraphs below (1 to 11) are this docstring's own. The chain's pins carry
this gate's own pin numbers and are named in the failure text as "chain pin N": paragraph 3 holds
pin 7 (the lane order), paragraph 4 holds pins 1 to 5, 8, 9 and 12 (the arm's body, its two OS
calls, the loop start, the result fields it never writes, the notify flags, the native view, the
ProbeJob initialiser count and the empty-prefix guard), paragraph 5 holds pin 10 (the install's
order), paragraph 6 holds pins 6a and 6b (the consumer's helpers and where they are called),
paragraph 7 holds pin 11 (the ProbeLaunch initialiser count), paragraph 8 holds pin 13 (the
harvest's install guard), paragraph 9 holds pin 14 (the order of rows 6 and 7) and paragraph 10
holds pin 15 (the clear sites of the starvation episode) and paragraph 11 holds pin 16 (a
verification never arms, #9604).

On Windows a predefined root (HKEY_CURRENT_USER and its siblings) is ONE shared pseudo-handle for
the whole process. Opening it with a null subkey signals every notification pending on it, and
closing it signals ALL of them, so a watch sheltered at the hive root re-arms in a loop (and two
such watches ping-pong each other). The two guards that end the loop are Windows-only text that the
unit suites on Linux and macOS cannot execute, so they are pinned here on source text. Over
agents/core/src/spark_registry.cpp:

  1. Guard 2: `probe_once` makes exactly TWO `RegOpenKeyExW(` calls (the target open and the
     ancestor walk's open), and neither passes a null or empty subkey. The walk must reach the
     hive root by assigning the root handle itself, never by opening it with a null subkey.
  2. Guard 1: the file has exactly ONE `RegCloseKey(` call, and `RegKeyHandle::reset` tests
     `is_predefined_hkey(` BEFORE it, so a predefined value is never closed. The `if` condition
     that guards the close must contain the NEGATED call `!is_predefined_hkey(` (an inverted
     polarity would close only the predefined value) and must not contain `||` (a disjunction
     such as `|| true` makes the guard vacuous) and must contain it with the handle being closed
     as its argument, `!is_predefined_hkey(h_)` (whitespace ignored), so a guard that tests some
     other handle, such as `!is_predefined_hkey(h)` or `(nullptr)`, is reported.
  3. Lane order (#7877 R3 commit A0-2, pin 7): the file declares `SparkDetachedLane verify_lane_;`
     exactly once and `SparkDetachedLane drain_lane_;` exactly once, the verification lane FIRST.
     The constructor initialises the verification lane from the F3 counter before the counter is
     moved into the drain lane, and member initialisers run in DECLARATION order: a verification
     lane declared after the drain lane would copy a moved-from pointer, so its workers would never
     be counted by the agent's F3 hard-exit decision, and nothing else would notice. W27 proves the
     count at run time on Windows; this pin is the cross-platform second net. Two more parts of
     the same pin: `kRegVerifyLaneCap` is defined exactly once and to the literal `4` (W25 counts
     against the production cap and expects four, and the lane's bound is a documented fleet-wide
     claim), and `std::move(f3_counter)` is the first argument of exactly ONE lane initialiser,
     `drain_lane_(`, so a move placed on the probe or verification lane (which would leave the
     drain lane, initialised last, copying a moved-from pointer) is reported. The only other
     `std::move(f3_counter)` the file may hold is the factory's own forward into
     `std::make_unique<...>(`; any other occurrence is reported. The
     in-memory mutations of the self-test are the M34 family: the declaration order, the cap
     literal, and the place of the move.

  4. The chain arm (#7877 R3 PR-A; lexical pins 1 to 5, 8, 9 and 12 of this gate). The ancestor
     event chain tries to hold a NAME-only notification on each configured ancestor of a watched key
     that it can open and register.
     Its arm, `void arm_chain(ProbeResult& r) noexcept`, is a body of its own (DEFINED ONCE and
     inline, so `body_of` reads the definition: a forward declaration or a second definition is
     reported), so that the `probe_once` pin above (exactly two opens) stays true. In that body:
     pin 1, exactly ONE `RegOpenKeyExW(` and its subkey is neither null nor empty; pin 2, exactly
     ONE `RegNotifyChangeKeyValue(` whose first argument ends in `.get()` (a node handle, never the
     predefined root) and the token `is_predefined_hkey(` occurs BEFORE it; pin 3, the loop starts
     at component one (`for (std::uint8_t k = 1;`), so the root is never a node; pin 4, the body
     never writes `r.ok`, `r.err`, `r.stage` or `r.key` (a chain failure degrades the chain and
     never fails the establishment that carries it; a READ of `r.key` is allowed); pin 5, the
     notify is non-recursive (`FALSE`) and NAME-only (`REG_NOTIFY_CHANGE_NAME |
     REG_NOTIFY_THREAD_AGNOSTIC`, no `LAST_SET`). Pin 8: the file names no `KEY_WOW64_32KEY` or
     `KEY_WOW64_64KEY` (native view; one of the clause's two legs, the other being that the
     agent's Windows build is x64). Pin 9: every `ProbeJob{` construction site has exactly 16
     top-level initialisers (the 12 of the job plus `want_chain`, `create_chain_wait`,
     `chain_budget`, `chain_hook`): an omitted trailing member value-initialises to `false`
     SILENTLY, and there are exactly 3 sites (a fourth is a new construction site to review). The
     value of `want_chain` at each site (the one predicate `want_chain_locked`) is not pinned
     here: pin 9 counts
     initialisers, not values. Initialisers are split at top-level commas of ()[]{}; a
     template argument list with a comma would be miscounted (none occurs at the sites). A site is
     `ProbeJob{`, a named brace-initialised local (`ProbeJob extra{`, `ProbeJob extra = {`,
     `ProbeJob extra={`) or the same after `emplace(`; `struct ProbeJob {` is the definition.
     Pin 12 (g3-safe-1): arm_chain asks `if (!registry_chain::prefix_cut_usable(subkey_w, cut))` of
     every cut exactly once (the arguments, whitespace ignored, are `subkey_w` and `cut`: a guard
     that asks about `cut + 1` or a constant is reported), BEFORE the node open, and the guarded
     block leaves the iteration (`break;`,
     `continue;` or `return;`): a key that starts with a backslash cuts at an EMPTY prefix, and
     `RegOpenKeyExW(root, L"")` completes every notification pending on the predefined root.

  5. The chain install (#7877 R3 PR-A; lexical pin 10 of this gate). The one function that
     touches a watch's installed chain, `bool install_chain_locked(RegWatch& w, ProbeResult& res,
     SweepWork& work)`, is DEFINED ONCE and inline (a forward declaration makes the body lookup
     read the wrong body, so the header must occur exactly once and not be followed by `;`).
     Closing a key signals the event it was registered on, and a closed event must never be the
     target of a live wait, so the wait is repointed (or disarmed) BEFORE the superseded chain is
     retired, in BOTH branches of the two-branch body. In that body: exactly TWO
     `SetThreadpoolWait(` tokens (the repoint and the disarm), exactly ONE
     `old_chains.push_back(std::move(w.chain_keys))` and exactly ONE
     `old_events.push_back(std::move(w.chain_event))` (the WATCH-side retire), and the LAST
     `SetThreadpoolWait(` precedes the FIRST of the two retire tokens. A first-occurrence compare
     alone would stay green when one branch is reordered, because the other branch's earlier
     `SetThreadpoolWait(` would still lead; the counts refuse a second retire statement planted
     ahead of the disarm branch and last-before-first refuses a retire ahead of either branch.
     The RESULT-side disposal (`old_chains.push_back(std::move(res.chain_keys))`, reached by the
     keep branch and by a degraded entry before any `SetThreadpoolWait(`) is deliberately not
     constrained. The two watch-side statements are spelled exactly so (whitespace collapses but
     identifiers stay): a different spelling makes the token absent and the pin fails loudly.
     Runtime proof of the same order is the recorded `repoint`/`disarm`/`retire` stages of the
     chain test hook (W34); this pin is the second net.

  6. The chain consumer (#7877 R3 PR-A; lexical pins 6a and 6b of this gate). Owed chain
     debt is turned into one event verification by the sweeper, and the sweeper is woken for it,
     by TWO named helpers that are DEFINED ONCE and inline (a forward declaration makes the body
     lookup read the wrong body): `bool chain_due_locked(...)` (the due test, the best-effort room
     check, the restamps and the staging) and `void chain_wake_locked(...)` (the wake clause).
     Pin 6a: neither body names the path-verification interval (`path_verify_interval`,
     `verify_interval`, `path_verify_ms_`) or the enablement predicate (`chain_enabled(`). The
     chain's due test and wake are functions of the debt and the floor alone: debt exists only
     where a chain was armed, so an interval of zero (the one-switch OFF) must neither stage it
     nor stop the sweeper waking for it, and an enablement test here would leave owed debt that
     can never be staged and a wake that never advances. Pin 6b: the call of each helper PRECEDES
     the periodic guard in its Idle case, so it cannot sit inside the `interval > 0` test (the
     sweep's `chain_due_locked(` before the first `path_verify_interval().count() > 0`, the wake's
     `chain_wake_locked(` before the first `verify_interval.count() > 0`). Moving either call into
     or after the guard makes the chain a function of the interval, the one coupling D2 rules out
     (M11). `sweep_locked` and `next_wake_locked` are themselves DEFINED ONCE and inline (a declaration
     or a second definition makes the body lookup read the wrong body), each holds exactly one
     Idle case, and every call of the helper before the slice's terminator precedes the periodic
     guard (the last such call is the one compared, so a second call planted inside or after the
     guard but before the terminator is refused; a call planted after the terminator is not
     read). The bodies are read from the Idle case of `sweep_locked` up to its first `break;` and
     of `next_wake_locked` up to its first `continue;`, so a missing case or token fails loudly.

  7. The probe launch (#7877 R3 PR-A; lexical pin 11 of this gate, the pin-9 shape for the
     other positional initialiser). `ProbeLaunch` is brace-initialised at exactly ONE site,
     `work.probe_launches.push_back({...})` in sweep_locked's Deferred case, with its seven
     members positionally: `key`, `gen`, `job`, `status`, `call`, `verify` and `event`. `event` is
     the LAST member and has a default member initialiser, so an omitted trailing initialiser
     value-initialises to `false` SILENTLY, and the consequence is an event verification counted
     as a periodic one (`launched()` never called, the floor anchor never moved, the debt's floor
     never held). The pin counts `probe_launches.push_back({` sites (exactly 1: a second is a new
     construction site to review) and the top-level initialisers of each (exactly 7). The value
     of `event` is not pinned (the runtime net is W3: `verify_launched == 0` with
     `chain_verify_launched >= 1`). A site is `probe_launches.push_back({`, `probe_launches.
     emplace_back({`, `probe_launches.emplace_back(a, b, ...)` (counted on its call arguments),
     `ProbeLaunch{` or a named `ProbeLaunch x{` / `ProbeLaunch x = {`; `struct ProbeLaunch {` is the
     definition.

  8. The harvest's install guard (#7877 R3 PR-A, Gate 8 round 5, g4-up-1; lexical pin 13).
     `finish_verify_locked` is DEFINED ONCE and inline and holds exactly ONE `installed =
     install_chain_locked(` call, whose governing `if` has `registry_chain::root_outcome_admitted(
     r->held_components, held_is_hive_root(w))` as a top-level `&&` conjunct, argument for argument
     (whitespace ignored): the fresh walk's root outcome (a result with no held key) replaces the
     chain only of a watch that itself holds the hive root, and installing it over a watch that holds
     a real ancestor replaces the live chain with an empty one that reads as `root`. A disjunction,
     a negation, a constant in place of `held_is_hive_root(w)`, another count or a top-level `||`
     anywhere in the condition (`guard && x || y` keeps the guard a conjunct of only one side of the
     disjunction) is reported.

  9. The order of rows 6 and 7 (g3-qe-4, M9; lexical pin 14). From `const bool decided = gate ==
     StrikeGate::Decided;` to the end of `finish_verify_locked`, every scalar write and every move
     that cannot throw comes BEFORE the one allocating push (`work.actions.push_back(`, exactly one):
     `w.probe = ProbeState::Idle;`, the settle and the void (`settle_decided(`, `void_snapshot(`),
     `w.needs_resync = true;` and `w.resync_epoch = ++resync_epoch_;` must each be present and none
     may occur after the push, so a throw at the push leaves an Idle watch with its debt converted
     and never a Pending watch with no call.

 10. The starvation episode's clear sites (#7877 R3 PR-A, Gate 8 round 7, g8f-up-2 and g8f-qe-2;
     lexical pin 15). `clear_chain_starvation_locked` is DEFINED ONCE and CALLED at exactly four
     sites, each pinned by its text (whitespace ignored): `chain_due_locked`'s `!w.chain.owed()`
     return and its `!w.armed || w.chain.snap != 0 || w.probe != ProbeState::Idle` return (two
     calls in that body, and `if (now < w.chain.due_at) return false;` does NOT clear: a watch
     only sleeping until its due time keeps its anchor), `sweep_locked`'s
     `if (w.probe != ProbeState::Idle) clear_chain_starvation_locked(w);` immediately before the
     `switch (w.probe) {` (one call in that body, so the Deferred arm, the arm where a refused
     launch waits out its admission backoff, never clears), and the `if (pl.event) {...}` block of
     `reconcile_probe_launches_locked` after `registry_chain::launched(`. Deleting a clear lets a
     stale anchor make the first Idle pass after an ineligible window fire the starvation line at
     once and blame the lane; a clear added elsewhere ends an episode the pin does not expect.
     The pin states where the episode ends today, not that this set is the right one: a change of
     the set (for instance not clearing while a launch is refused) is a design change that
     updates this pin deliberately.

 11. A verification never arms, and an unarmed result is never installed (#9604; lexical pin 16).
     A verification opens, reads the name and closes; installing its handle would leave the watch
     deaf, and no unit test on Linux or macOS executes any of this. In `probe_once`, exactly two
     `RegNotifyChangeKeyValue(` calls, each inside an `if (!is_verification) {` block, and exactly
     two `r.armed =` writes, each in such a block after its notify; the file holds no other write of
     `armed` on a probe result (`r` or `res`). The whole file holds exactly three
     `RegNotifyChangeKeyValue(` calls (those two and `arm_chain`'s), so none can be added in the
     job's `operator()` or a helper. `probe_once` creates the target event once
     (`r.event.reset(`), inside such a block. `commit_locked` is DEFINED ONCE and refuses first:
     an `if (!res.armed) {` block that returns precedes the two target installs
     (`w.event = std::move(` and `w.open_key = std::move(`), each of which occurs exactly once in
     the file, inside `commit_locked`. `resolve_ancestor_verify_locked` (the verdict on an
     Ancestor-mode verification) calls no `commit_locked(`, and in `resolve_probe_locked` a
     converted verification leaves through `if (was_verification) {` ... `return;` before the one
     `commit_locked(` call. The flag itself is pinned at its source: of the three `ProbeJob{`
     sites, the one arming site (first initialiser `root`) passes `false` for `is_verification`
     (the 12th initialiser), the two re-arm sites (`w.root`) pass `w.verify_probe`, and no
     `is_verification` assignment exists anywhere. Stated limit: a second name for the result or
     the watch evades the write and install counts; the runtime refusal in `commit_locked` is the
     net for the first.

Robustness: `//` and `/* */` comments are blanked (the text of a string or character literal is
blanked too, so a log or stage string that names an API cannot count as a call) and whitespace is
collapsed, so a commented-out guard cannot satisfy a pin. Lexical only. Stated limits: an aliased
root (`HKEY r = root; RegOpenKeyExW(r, ...)`) still passes the subkey test because the test is on
the subkey argument, and a null subkey written through a named constant or a helper call evades
it; a guard that is present but not reached (dead branch) is not seen. Known survivors, also
not seen: a construction by parenthesised aggregate initialisation or `emplace(a, b, ...)` of a
`ProbeJob` (pin 9 counts brace sites only; pin 11 does count `emplace_back(a, b, ...)`), members
assigned after a default construction, the guard of pin 12 or 13 satisfied by a call whose result
is ignored or whose block is dead, and the order of pin 14 defeated by a helper that hides a write
(it reads the spelled statements); a double negation `!!is_predefined_hkey(h_)` (it still contains the negated call), a
vacuous ternary such as `!is_predefined_hkey(h_) ? true : true` in the condition, `#if 0` around
only the operand (the `//` and `/* */` blanking does not model the preprocessor), and a replaced
body of `is_predefined_hkey` itself: no unit test covers the predicate on any OS (rig cases N15 and
N15c do). Pin 15 matches the exact text of each pinned statement, and pin 12's regex does too: a
harmless re-bracing, or a merge of a pinned statement with its neighbour, is a false red, and the
pin is edited in the same change. Pin 15 does not see a clear added by a direct field write (for
example `w.chain_due_since = {}`) or a `clear_chain_starvation_locked` body weakened to do less;
the Windows starvation section (a) is the net for the helper body. The self-test plants each
violation in a small in-memory source that is first shown to pass, and requires it flagged; a
mutation whose pattern no longer matches fails loudly rather than passing vacuously.

Against a mechanism without the guards (the walk's open is
`RegOpenKeyExW(root, p.empty() ? nullptr : wp.c_str(), ...)` and `reset` closes any handle) this
gate fails, and that failure means the root-sheltered notify loop is back.

Usage: python3 tests/test_registry_root_guard_lexical.py
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = "agents/core/src/spark_registry.cpp"
PROBE_HEADER = "void probe_once(ProbeResult& r)"
RESET_HEADER = "void reset(HKEY h = nullptr)"
OPEN = "RegOpenKeyExW("
CLOSE = "RegCloseKey("
PREDEFINED = "is_predefined_hkey("
NEGATED = "!is_predefined_hkey("
NEGATED_ARG = "!is_predefined_hkey(h_)"  # the member the reset() guard tests, argument included
# Pin 7 (A0-2): the two lane declarations whose ORDER carries the F3 counter hand-off.
VERIFY_LANE = "SparkDetachedLane verify_lane_;"
DRAIN_LANE = "SparkDetachedLane drain_lane_;"
VERIFY_CAP = "kRegVerifyLaneCap"
MOVE_F3 = "std::move(f3_counter)"
DRAIN_INIT = "drain_lane_("
# Chain pins 1 to 5, 8, 9 and 12 (A-4).
CHAIN_HEADER = "void arm_chain(ProbeResult& r) noexcept"
CHAIN_NOTIFY = "RegNotifyChangeKeyValue("
CHAIN_NODE = "node.get()"  # pin 2: the node just opened, never `r.key.get()` or the root
CHAIN_LOOP = "for (std::uint8_t k = 1;"
CHAIN_FILTER = "REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_THREAD_AGNOSTIC"
_CHAIN_RESULT_WRITES = (
    re.compile(r"\br\.(?:ok|err|stage)\b"),
    re.compile(r"\br\.key\s*=(?!=)"),
    re.compile(r"\br\.key\.reset\("),
)
# Pin 10 (A-5): the chain install's header and the two watch-side retire statements.
INSTALL_HEADER = "bool install_chain_locked(RegWatch& w, ProbeResult& res, SweepWork& work)"
SET_WAIT = "SetThreadpoolWait("
RETIRE_KEYS = "old_chains.push_back(std::move(w.chain_keys))"
RETIRE_EVENT = "old_events.push_back(std::move(w.chain_event))"
# Chain pins 6a and 6b (A-6b): the two consumer helpers, the two Idle cases that call them.
CHAIN_DUE_HEADER = "bool chain_due_locked("
CHAIN_WAKE_HEADER = "void chain_wake_locked("
SWEEP_HEADER = "void sweep_locked(SweepWork& work)"
CLEAR_DEF = "static void clear_chain_starvation_locked(RegWatch& w) noexcept {"
CLEAR_CALL = "clear_chain_starvation_locked("
CLEAR_CALL_SITES = 4  # chain_due_locked x2, sweep_locked x1, reconcile_probe_launches_locked x1
RECONCILE_HEADER = "void reconcile_probe_launches_locked(SweepWork& work) noexcept"
CLEAR_DUE_RETURNS = (
    "if(!w.chain.owed()){clear_chain_starvation_locked(w);returnfalse;}",
    "if(!w.armed||w.chain.snap!=0||w.probe!=ProbeState::Idle)"
    "{clear_chain_starvation_locked(w);returnfalse;}",
)
SLEEP_RETURN = "if(now<w.chain.due_at)returnfalse;"
CLEAR_SWEEP = "if(w.probe!=ProbeState::Idle)clear_chain_starvation_locked(w);switch(w.probe){"
CLEAR_RECONCILE = (
    "if(pl.event){registry_chain::launched(w->chain,Clock::now());"
    "chain_verify_launched_.fetch_add(1,std::memory_order_relaxed);"
    "clear_chain_starvation_locked(*w);}"
)
NEXT_WAKE_HEADER = "Clock::time_point next_wake_locked(Clock::time_point now) const"
IDLE_CASE = "case ProbeState::Idle:"
SWEEP_PERIODIC_GUARD = "path_verify_interval().count() > 0"
WAKE_PERIODIC_GUARD = "verify_interval.count() > 0"
_INTERVAL_NAMES = re.compile(r"verify_interval|path_verify_ms_|chain_enabled\(")
_WOW64 = re.compile(r"KEY_WOW64_(?:32|64)KEY")
# A construction site is `ProbeJob{`, `ProbeJob extra{`, `ProbeJob extra = {` or `ProbeJob extra={` (a
# named local brace-initialised the same way); `struct ProbeJob {` is the definition, not a site.
_PROBE_JOB_SITE = re.compile(
    r"(?<![A-Za-z0-9_])(?<!struct )ProbeJob(?: [A-Za-z_][A-Za-z0-9_]*)?(?: ?=)? ?\{")
PROBE_JOB_SITES = 3
PROBE_JOB_INITIALISERS = 16  # the 12 of the job, then want_chain, create_chain_wait, chain_budget, chain_hook
# A ProbeLaunch site is `probe_launches.push_back({`, `probe_launches.emplace_back({`, `ProbeLaunch{`,
# `ProbeLaunch x{` / `ProbeLaunch x = {` (brace forms, the brace is the match end), or
# `probe_launches.emplace_back(a, b, ...)` (the parenthesised form, counted on its call arguments).
_PROBE_LAUNCH_BRACE_SITE = re.compile(
    r"probe_launches\.(?:push_back|emplace_back)\(\s*\{|"
    r"(?<![A-Za-z0-9_])(?<!struct )ProbeLaunch(?: [A-Za-z_][A-Za-z0-9_]*)?(?: ?=)? ?\{")
_PROBE_LAUNCH_PAREN_SITE = re.compile(r"probe_launches\.emplace_back\(\s*(?![{)\s])")
PROBE_LAUNCH_SITES = 1
PROBE_LAUNCH_INITIALISERS = 7  # key, gen, job, status, call, verify, event
# Chain pin 12 (arm_chain refuses an empty prefix or an empty component before the open), pin 13 (the
# harvest's install is guarded by the root-outcome rule) and pin 14 (the order of rows 6 and 7).
PREFIX_USABLE = "prefix_cut_usable("
_PREFIX_USABLE_GUARD = re.compile(r"if \(!(?:registry_chain::)?prefix_cut_usable\(")
# The arguments of that call, whitespace ignored: the watch's wide subkey and the cut being asked
# about, so a guard that asks about another cut (`cut + 1`) or a constant is reported.
PREFIX_USABLE_ARGS = ("subkey_w", "cut")
FINISH_HEADER = "void finish_verify_locked("
FINISH_TAIL_START = "const bool decided = gate == StrikeGate::Decided;"
INSTALL_CALL = "installed = install_chain_locked("
_ROOT_ADMIT = re.compile(
    r"(?:registry_chain::)?root_outcome_admitted\(r->held_components,held_is_hive_root\(w\)\)")
ROW6_PUSH = "work.actions.push_back("
ROW6_BEFORE_PUSH = (
    "w.probe = ProbeState::Idle;",
    "settle_decided(",
    "void_snapshot(",
    "w.needs_resync = true;",
    "w.resync_epoch = ++resync_epoch_;",
)
VERIFY_GUARD = "if (!is_verification) {"
EVENT_CREATE = "r.event.reset("  # the target notify's event, created by an arming probe only
NOTIFY_CALLS = 3  # the whole file: the target and ancestor notifies and arm_chain's
VERIFY_FLAG_INDEX = 11  # `is_verification` among the ProbeJob initialisers
VERIFY_FLAG_BY_ROOT = {"root": ("false", 1), "w.root": ("w.verify_probe", 2)}
_VERIFY_FLAG_ASSIGN = re.compile(r"(?<![A-Za-z0-9_])is_verification ?(?:[|&^]?=)(?!=)")
ARMED_WRITE = re.compile(r"(?<![A-Za-z0-9_])(?:r|res)(?:\.|->)armed\s*=(?!=)")
COMMIT_HEADER = "void commit_locked(RegWatch& w, ProbeResult res, SweepWork& work)"
COMMIT_REFUSAL = "if (!res.armed) {"
COMMIT_CALL = "commit_locked("
TARGET_INSTALLS = ("w.event = std::move(", "w.open_key = std::move(")
ANCESTOR_VERIFY_HEADER = "void resolve_ancestor_verify_locked("
RESOLVE_PROBE_HEADER = "void resolve_probe_locked("
CONVERTED = "if (was_verification) {"
HINT = (" (this gate pins the hive pseudo-handle guards of the Registry mechanism; if the code"
        " was legitimately restructured, update tests/test_registry_root_guard_lexical.py)")

_BLANK = re.compile(r'"(?:\\.|[^"\\])*"|' + r"'(?:\\.|[^'\\])'" + r"|//[^\n]*|/\*.*?\*/", re.S)


def _blank_one(m):
    s = m.group(0)
    if s[0] in "\"'":
        return s[0] + ("x" if len(s) > 2 else "") + s[0]  # literal: keep emptiness, drop the text
    return " "  # comment


def normalise(src):
    """Blank comments and literal text, then collapse whitespace."""
    return re.sub(r"\s+", " ", _BLANK.sub(_blank_one, src))


def matching(text, open_idx, opener, closer):
    """Index just past the closer that matches text[open_idx] == opener (-1 if unbalanced)."""
    depth = 0
    for i in range(open_idx, len(text)):
        if text[i] == opener:
            depth += 1
        elif text[i] == closer:
            depth -= 1
            if depth == 0:
                return i + 1
    return -1


def body_of(text, header):
    """The text of the `{ ... }` body that follows `header`, or None when not found."""
    at = text.find(header)
    if at < 0:
        return None
    brace = text.find("{", at + len(header))
    if brace < 0:
        return None
    end = matching(text, brace, "{", "}")
    return None if end < 0 else text[brace:end]


def _split_top(inner):
    """Split `inner` at its top-level commas (depth counted over ()[]{} only)."""
    args, depth, cur = [], 0, []
    for ch in inner:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    args.append("".join(cur).strip())
    return args


def call_args(text, call_start):
    """The top-level comma-separated arguments of the call whose '(' ends `call_start`'s token."""
    paren = text.index("(", call_start)
    end = matching(text, paren, "(", ")")
    return _split_top(text[paren + 1:end - 1])


def brace_args(text, brace):
    """The top-level comma-separated initialisers of the aggregate whose '{' is text[brace]
    (a trailing comma does not add one); None when the braces are unbalanced."""
    end = matching(text, brace, "{", "}")
    if end < 0:
        return None
    args = _split_top(text[brace + 1:end - 1])
    return args[:-1] if len(args) > 1 and args[-1] == "" else args


def slice_between(text, start_token, end_token):
    """The text between the first `start_token` and the first `end_token` after it (the start
    token included), or None when either is missing (a missing token fails loudly)."""
    if text is None:
        return None
    at = text.find(start_token)
    if at < 0:
        return None
    end = text.find(end_token, at + len(start_token))
    return None if end < 0 else text[at:end]


_NULLISH = re.compile(r'\bnullptr\b|\bNULL\b|(?<![A-Za-z0-9_])L?""|^0$')


def close_condition(body, close_idx):
    """The condition of the `if (...)` directly governing the close at body[close_idx], or None."""
    at = body.rfind("if (", 0, close_idx)
    if at < 0:
        return None
    paren = at + len("if ")
    end = matching(body, paren, "(", ")")
    if end < 0 or end > close_idx:
        return None
    if not re.fullmatch(r"\{?\s*(?:::)?\s*", body[end:close_idx]):
        return None  # something sits between the condition and the close: it does not govern it
    return body[paren + 1:end - 1]


def _split_and(cond):
    """Split `cond` at its top-level `&&` (depth counted over ()[]{} only)."""
    parts, depth, cur, i = [], 0, [], 0
    while i < len(cond):
        ch = cond[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if depth == 0 and cond.startswith("&&", i):
            parts.append("".join(cur).strip())
            cur = []
            i += 2
            continue
        cur.append(ch)
        i += 1
    parts.append("".join(cur).strip())
    return parts


def _has_top_level_or(cond):
    """True when `cond` holds a `||` outside every ()[]{} (depth counted over those only)."""
    depth, i = 0, 0
    while i < len(cond):
        ch = cond[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth == 0 and cond.startswith("||", i):
            return True
        i += 1
    return False


def if_block(text, if_at):
    """The statement an `if (...)` starting at text[if_at] governs: the `{...}` block, or the single
    statement up to its `;`; None when it cannot be read."""
    paren = text.find("(", if_at)
    end = matching(text, paren, "(", ")") if paren >= 0 else -1
    if end < 0:
        return None
    rest = text[end:].lstrip()
    start = len(text) - len(rest)
    if rest.startswith("{"):
        stop = matching(text, start, "{", "}")
        return None if stop < 0 else text[start:stop]
    semi = text.find(";", start)
    return None if semi < 0 else text[start:semi + 1]


def problems(src):
    t = normalise(src)
    out = []

    probe = body_of(t, PROBE_HEADER)
    if probe is None:
        out.append(f"{SOURCE}: cannot find the body of `{PROBE_HEADER}`")
    else:
        starts = [m.start() for m in re.finditer(re.escape(OPEN), probe)]
        if len(starts) != 2:
            out.append(f"{SOURCE}: probe_once must make exactly 2 {OPEN} calls (the target open"
                       f" and the ancestor walk's open), found {len(starts)}")
        for i, s in enumerate(starts, 1):
            args = call_args(probe, s)
            if len(args) < 2 or _NULLISH.search(args[1]):
                out.append(f"{SOURCE}: probe_once {OPEN} call {i} passes a null or empty subkey"
                           f" ({args[1] if len(args) > 1 else '<no subkey argument>'!r}); the walk"
                           f" must reach the hive root by assigning the root handle, never by"
                           f" opening it with a null subkey (guard 2)")

    closes = len(re.findall(re.escape(CLOSE), t))
    if closes != 1:
        out.append(f"{SOURCE}: expected exactly 1 {CLOSE} call (RegKeyHandle::reset), found"
                   f" {closes}")

    reset = body_of(t, RESET_HEADER)
    if reset is None:
        out.append(f"{SOURCE}: cannot find the body of `{RESET_HEADER}`")
    else:
        guard, close = reset.find(PREDEFINED), reset.find(CLOSE)
        if guard < 0:
            out.append(f"{SOURCE}: RegKeyHandle::reset must test {PREDEFINED} so a predefined"
                       f" hive handle is never closed (guard 1)")
        elif 0 <= close < guard:
            out.append(f"{SOURCE}: RegKeyHandle::reset must test {PREDEFINED} BEFORE it calls"
                       f" {CLOSE} (guard 1)")
        elif close >= 0:
            cond = close_condition(reset, close)
            if cond is None:
                out.append(f"{SOURCE}: the {CLOSE} call in RegKeyHandle::reset must sit under an"
                           f" `if (...)` condition (guard 1)")
            else:
                if NEGATED not in cond:
                    out.append(f"{SOURCE}: the condition guarding {CLOSE} in RegKeyHandle::reset"
                               f" must contain the negated call {NEGATED} (guard 1 polarity),"
                               f" found `{cond}`")
                elif NEGATED_ARG not in re.sub(r"\s+", "", cond):
                    out.append(f"{SOURCE}: the condition guarding {CLOSE} in RegKeyHandle::reset"
                               f" must test the handle it is about to close, {NEGATED_ARG}"
                               f" (a different argument guards another handle), found `{cond}`")
                if "||" in cond:
                    out.append(f"{SOURCE}: the condition guarding {CLOSE} in RegKeyHandle::reset"
                               f" must not contain `||` (a disjunction such as `|| true` makes"
                               f" the guard vacuous), found `{cond}`")

    # Pin 7: the verification lane is declared exactly once, exactly one drain lane is declared,
    # and the verification lane comes first (initialisation follows declaration order).
    verify_at = [m.start() for m in re.finditer(_decl_pattern(VERIFY_LANE), t)]
    drain_at = [m.start() for m in re.finditer(_decl_pattern(DRAIN_LANE), t)]
    if len(verify_at) != 1:
        out.append(f"{SOURCE}: expected exactly 1 `{VERIFY_LANE}` declaration, found"
                   f" {len(verify_at)} (pin 7)")
    if len(drain_at) != 1:
        out.append(f"{SOURCE}: expected exactly 1 `{DRAIN_LANE}` declaration, found"
                   f" {len(drain_at)} (pin 7)")
    if len(verify_at) == 1 and len(drain_at) == 1 and verify_at[0] > drain_at[0]:
        out.append(f"{SOURCE}: `{VERIFY_LANE}` must be declared BEFORE `{DRAIN_LANE}`: the"
                   f" constructor copies the F3 counter into the verification lane before moving"
                   f" it into the drain lane, and initialisers run in declaration order (pin 7)")

    # Pin 7, the cap: defined exactly once, to the literal 4.
    caps = re.findall(r"(?<![A-Za-z0-9_])" + VERIFY_CAP + r" = ([^;]*);", t)
    if len(caps) != 1:
        out.append(f"{SOURCE}: expected exactly 1 definition of {VERIFY_CAP}, found {len(caps)}"
                   f" (pin 7)")
    elif caps[0].strip() != "4":
        out.append(f"{SOURCE}: {VERIFY_CAP} must be the literal 4, found `{caps[0].strip()}`"
                   f" (pin 7)")

    # Pin 7, the move: the F3 counter is moved into exactly ONE lane initialiser, the drain
    # lane's (initialised last); the only other `std::move(f3_counter)` the file may hold is the
    # factory's own forward into the constructor (`std::make_unique<...>(std::move(f3_counter)`).
    lane_moves = re.findall(r"([A-Za-z0-9_]+) ?\( ?" + re.escape(MOVE_F3), t)
    lane_moves = [n for n in lane_moves if n.endswith("_lane_")]
    total = len(re.findall(re.escape(MOVE_F3), t))
    forwards = len(re.findall(r"std::make_unique<[A-Za-z0-9_:]+> ?\( ?" + re.escape(MOVE_F3), t))
    if lane_moves != ["drain_lane_"]:
        out.append(f"{SOURCE}: `{MOVE_F3}` must be the first argument of exactly one lane"
                   f" initialiser, `{DRAIN_INIT}...)`, found {lane_moves}: a move on another lane"
                   f" leaves the drain lane copying a moved-from pointer (pin 7)")
    elif total != len(lane_moves) + forwards:
        out.append(f"{SOURCE}: `{MOVE_F3}` appears {total} times, expected the drain lane's one"
                   f" plus the factory's {forwards} forward into make_unique (pin 7)")

    out.extend(chain_problems(t))
    out.extend(install_problems(t))
    out.extend(consumer_problems(t))
    out.extend(finish_problems(t))
    out.extend(starvation_problems(t))
    out.extend(arm_problems(t))
    return out


def chain_problems(t):
    """Chain pins 1 to 5 (the body of `arm_chain`), 8 (no WOW64 view flag) and 9 (the
    `ProbeJob{` initialiser count), over normalised text `t`."""
    out = []
    headers = t.count(CHAIN_HEADER)
    if headers != 1:
        out.append(f"{SOURCE}: expected exactly 1 occurrence of `{CHAIN_HEADER}`, found {headers}:"
                   f" define it once, inline (a forward declaration or a second definition makes"
                   f" the body lookup read the wrong body) (chain pin 1)")
    elif re.search(re.escape(CHAIN_HEADER) + r" ?;", t):
        out.append(f"{SOURCE}: `{CHAIN_HEADER}` is only declared here, not defined (chain pin 1)")
    chain = body_of(t, CHAIN_HEADER)
    if chain is None:
        out.append(f"{SOURCE}: cannot find the body of `{CHAIN_HEADER}` (chain pins 1 to 5)")
    else:
        opens = [m.start() for m in re.finditer(re.escape(OPEN), chain)]
        if len(opens) != 1:
            out.append(f"{SOURCE}: arm_chain must make exactly 1 {OPEN} call (the node open),"
                       f" found {len(opens)} (chain pin 1)")
        for s in opens:
            args = call_args(chain, s)
            if len(args) < 2 or _NULLISH.search(args[1]):
                out.append(f"{SOURCE}: arm_chain {OPEN} passes a null or empty subkey"
                           f" ({args[1] if len(args) > 1 else '<no subkey argument>'!r}): a node is"
                           f" opened by its configured prefix, never the root (chain pin 1)")
        notifies = [m.start() for m in re.finditer(re.escape(CHAIN_NOTIFY), chain)]
        if len(notifies) != 1:
            out.append(f"{SOURCE}: arm_chain must make exactly 1 {CHAIN_NOTIFY} call, found"
                       f" {len(notifies)} (chain pin 2)")
        else:
            nargs = call_args(chain, notifies[0])
            if not nargs or nargs[0] != CHAIN_NODE:
                out.append(f"{SOURCE}: arm_chain's {CHAIN_NOTIFY} must arm the owned node handle"
                           f" (first argument `{CHAIN_NODE}`), found"
                           f" `{nargs[0] if nargs else '<none>'}`: arming the predefined root"
                           f" queues a registration that any root open or close completes"
                           f" (chain pin 2)")
            guard = chain.find(PREDEFINED)
            if guard < 0 or guard > notifies[0]:
                out.append(f"{SOURCE}: arm_chain must test {PREDEFINED} BEFORE it calls"
                           f" {CHAIN_NOTIFY} (chain pin 2)")
            if len(nargs) < 3 or nargs[1] != "FALSE":
                out.append(f"{SOURCE}: arm_chain's {CHAIN_NOTIFY} must pass FALSE (non-recursive)"
                           f" as its second argument, found"
                           f" `{nargs[1] if len(nargs) > 1 else '<none>'}` (chain pin 5)")
            if len(nargs) < 3 or nargs[2] != CHAIN_FILTER:
                out.append(f"{SOURCE}: arm_chain's {CHAIN_NOTIFY} must pass exactly `{CHAIN_FILTER}`"
                           f" as its filter, found `{nargs[2] if len(nargs) > 2 else '<none>'}`"
                           f" (chain pin 5)")
        if "LAST_SET" in chain:
            out.append(f"{SOURCE}: arm_chain must not name LAST_SET: the chain is NAME-only (a"
                       f" value write on an ancestor is not a rename) (chain pin 5)")
        guards = [m.start() for m in _PREFIX_USABLE_GUARD.finditer(chain)]
        if chain.count(PREFIX_USABLE) != 1 or len(guards) != 1:
            out.append(f"{SOURCE}: arm_chain must ask `if (!...{PREFIX_USABLE}...)` of every cut exactly"
                       f" once, before the node open: a key that starts with a backslash cuts at an"
                       f" EMPTY prefix, and opening it completes every notification pending on the"
                       f" predefined root (chain pin 12)")
        else:
            pargs = tuple(re.sub(r"\s+", "", a) for a in call_args(chain, chain.find(PREFIX_USABLE)))
            if pargs != PREFIX_USABLE_ARGS:
                out.append(f"{SOURCE}: arm_chain's `{PREFIX_USABLE}` must be asked of the cut about to"
                           f" be opened, with the arguments `({', '.join(PREFIX_USABLE_ARGS)})`, found"
                           f" `({', '.join(pargs)})`: a guard that tests another cut or a constant"
                           f" lets the empty prefix through (chain pin 12)")
            # The WHOLE guard condition, whitespace ignored: a conjunct (`&& false`, `&& cut > 5`)
            # or a disjunct added to the guard changes which cuts it refuses, and the arguments
            # check above reads only the call.
            paren = chain.find("(", guards[0])
            cend = matching(chain, paren, "(", ")")
            cond = re.sub(r"\s+", "", chain[paren + 1:cend - 1]) if cend > 0 else ""
            if cond.removeprefix("!registry_chain::").removeprefix("!") != "prefix_cut_usable(subkey_w,cut)":
                out.append(f"{SOURCE}: arm_chain's `{PREFIX_USABLE}` guard condition must be exactly"
                           f" `!registry_chain::prefix_cut_usable(subkey_w, cut)`, found `{cond}`: an"
                           f" extra conjunct or disjunct changes which cuts it refuses (chain pin 12)")
            block = if_block(chain, guards[0])
            first_open = chain.find(OPEN)
            if first_open >= 0 and first_open < guards[0]:
                out.append(f"{SOURCE}: arm_chain's `{PREFIX_USABLE}` guard must PRECEDE the node"
                           f" open (chain pin 12)")
            if block is None or not re.search(r"\b(?:break|return|continue);", block):
                out.append(f"{SOURCE}: the `{PREFIX_USABLE}` guard in arm_chain must leave the"
                           f" iteration (`break;`, `continue;` or `return;`) without opening the"
                           f" cut (chain pin 12)")
        if CHAIN_LOOP not in chain:
            out.append(f"{SOURCE}: arm_chain's node loop must start at component one,"
                       f" `{CHAIN_LOOP}`: the hive root is never a node (chain pin 3)")
        for rx in _CHAIN_RESULT_WRITES:
            m = rx.search(chain)
            if m:
                out.append(f"{SOURCE}: arm_chain must not write the probe's own result"
                           f" (`{m.group(0)}`): a chain failure degrades the chain and never fails"
                           f" the establishment that carries it (chain pin 4)")

    wow = _WOW64.search(t)
    if wow:
        out.append(f"{SOURCE}: the file names `{wow.group(0)}`: every open is the native view,"
                   f" WOW6432Node is a literal path component (chain pin 8)")

    sites = [m.end() - 1 for m in _PROBE_JOB_SITE.finditer(t)]
    if len(sites) != PROBE_JOB_SITES:
        out.append(f"{SOURCE}: expected exactly {PROBE_JOB_SITES} `ProbeJob{{` construction sites,"
                   f" found {len(sites)}: a new site is one to review, then update this pin"
                   f" (chain pin 9)")
    for i, brace in enumerate(sites, 1):
        args = brace_args(t, brace)
        if args is None or len(args) != PROBE_JOB_INITIALISERS:
            out.append(f"{SOURCE}: `ProbeJob{{` site {i} has"
                       f" {'unbalanced braces' if args is None else len(args)} initialisers,"
                       f" expected {PROBE_JOB_INITIALISERS}: an omitted trailing member"
                       f" (want_chain) value-initialises to false SILENTLY (chain pin 9)")

    launch_sites = [brace_args(t, m.end() - 1) for m in _PROBE_LAUNCH_BRACE_SITE.finditer(t)]
    launch_sites += [call_args(t, m.start()) for m in _PROBE_LAUNCH_PAREN_SITE.finditer(t)]
    if len(launch_sites) != PROBE_LAUNCH_SITES:
        out.append(f"{SOURCE}: expected exactly {PROBE_LAUNCH_SITES} construction site of ProbeLaunch"
                   f" (`probe_launches.push_back({{`, `emplace_back`, `ProbeLaunch{{` or a named"
                   f" `ProbeLaunch x{{`), found {len(launch_sites)}: a new site is one to review,"
                   f" then update this pin (chain pin 11)")
    for i, args in enumerate(launch_sites, 1):
        if args is None or len(args) != PROBE_LAUNCH_INITIALISERS:
            out.append(f"{SOURCE}: the ProbeLaunch site {i} has"
                       f" {'unbalanced braces' if args is None else len(args)} initialisers,"
                       f" expected {PROBE_LAUNCH_INITIALISERS}: an omitted trailing member (event)"
                       f" value-initialises to false SILENTLY and an event verification would be"
                       f" counted as a periodic one (chain pin 11)")
    return out


def install_problems(t):
    """Chain pin 10: the order of the repoint/disarm and the watch-side retire in the one chain
    install, over normalised text `t`."""
    out = []
    headers = t.count(INSTALL_HEADER)
    if headers != 1:
        out.append(f"{SOURCE}: expected exactly 1 occurrence of `{INSTALL_HEADER}`, found {headers}:"
                   f" define it once, inline (a forward declaration or a second definition makes"
                   f" the body lookup read the wrong body) (chain pin 10)")
    elif re.search(re.escape(INSTALL_HEADER) + r" ?;", t):
        out.append(f"{SOURCE}: `{INSTALL_HEADER}` is only declared here, not defined (chain pin 10)")
    body = body_of(t, INSTALL_HEADER)
    if body is None:
        out.append(f"{SOURCE}: cannot find the body of `{INSTALL_HEADER}` (chain pin 10)")
        return out
    sets = body.count(SET_WAIT)
    if sets != 2:
        out.append(f"{SOURCE}: the chain install must hold exactly 2 {SET_WAIT} tokens (the repoint"
                   f" and the disarm), found {sets} (chain pin 10)")
    keys, events = body.count(RETIRE_KEYS), body.count(RETIRE_EVENT)
    if keys != 1:
        out.append(f"{SOURCE}: the chain install must hold exactly 1 `{RETIRE_KEYS}` (the"
                   f" watch-side retire), found {keys} (chain pin 10)")
    if events != 1:
        out.append(f"{SOURCE}: the chain install must hold exactly 1 `{RETIRE_EVENT}` (the"
                   f" watch-side retire), found {events} (chain pin 10)")
    retires = [i for i in (body.find(RETIRE_KEYS), body.find(RETIRE_EVENT)) if i >= 0]
    if sets >= 1 and retires and body.rfind(SET_WAIT) > min(retires):
        out.append(f"{SOURCE}: in the chain install the superseded chain is retired before the wait"
                   f" is repointed or disarmed in at least one branch: the LAST {SET_WAIT} must"
                   f" precede the first retire statement (closing a key signals the event it was"
                   f" registered on, and a closed event must never be a live wait's target)"
                   f" (chain pin 10)")
    return out


def finish_problems(t):
    """Chain pin 13 (the harvest's install is guarded by the root-outcome rule) and pin 14 (rows 6
    and 7 write every scalar before the one allocating push), over normalised text `t`."""
    out = []
    found = _defined_once(t, FINISH_HEADER, "chain pin 13")
    out.extend(found)
    if found:
        return out
    body = body_of(t, FINISH_HEADER)
    if body is None:
        out.append(f"{SOURCE}: cannot find the body of `{FINISH_HEADER}...)` (chain pin 13)")
        return out
    # Pin 13: the ONE install call of the harvest sits under a condition with the root-outcome rule
    # as a top-level conjunct, argument for argument.
    calls = body.count(INSTALL_CALL)
    if calls != 1:
        out.append(f"{SOURCE}: finish_verify_locked must make exactly 1 `{INSTALL_CALL}...)` call,"
                   f" found {calls} (chain pin 13)")
    else:
        cond = close_condition(body, body.find(INSTALL_CALL))
        conjuncts = [re.sub(r"\s+", "", c) for c in _split_and(cond)] if cond is not None else []
        if cond is not None and _has_top_level_or(cond):
            out.append(f"{SOURCE}: the condition guarding the install call in finish_verify_locked must"
                       f" not hold a top-level `||`: `guard && x || y` and `guard && x || (y || z)`"
                       f" read as `(guard && x) || ...`, so the install is reachable with the"
                       f" root-outcome rule false (chain pin 13)")
        if not any(_ROOT_ADMIT.fullmatch(c) for c in conjuncts):
            out.append(f"{SOURCE}: the install call in finish_verify_locked must sit under an `if`"
                       f" whose condition has `root_outcome_admitted(r->held_components,"
                       f" held_is_hive_root(w))` as a top-level `&&` conjunct: a root outcome (a"
                       f" fresh walk that reached the hive root) replaces the chain only of a watch"
                       f" that itself holds the root (chain pin 13)")
    # Pin 14: from `decided` on, every scalar write and every move that cannot throw precedes the
    # one allocating push (the Emit's key copy), so a throw there leaves an Idle watch with its debt
    # converted, never a Pending watch with no call.
    tail_at = body.find(FINISH_TAIL_START)
    if tail_at < 0:
        out.append(f"{SOURCE}: cannot find `{FINISH_TAIL_START}` in finish_verify_locked (chain pin 14)")
        return out
    tail = body[tail_at:]
    pushes = tail.count(ROW6_PUSH)
    if pushes != 1:
        out.append(f"{SOURCE}: rows 6 and 7 of finish_verify_locked must hold exactly 1"
                   f" `{ROW6_PUSH}` (the one allocating step, last), found {pushes} (chain pin 14)")
        return out
    push_at = tail.find(ROW6_PUSH)
    for token in ROW6_BEFORE_PUSH:
        if token not in tail:
            out.append(f"{SOURCE}: rows 6 and 7 of finish_verify_locked must hold `{token}` before"
                       f" the allocating push (chain pin 14)")
        elif tail.rfind(token) > push_at:
            out.append(f"{SOURCE}: `{token}` appears AFTER the allocating `{ROW6_PUSH}` in rows 6 and"
                       f" 7 of finish_verify_locked: a throw at the push would leave a Pending watch"
                       f" with no call instead of an Idle one with its debt converted (chain pin 14)")
    return out


def starvation_problems(t):
    """Chain pin 15: where the starvation episode ends (the clear sites), over normalised text
    `t`. Whitespace is ignored inside each pinned statement."""
    out = []
    pin = "chain pin 15"
    found = _defined_once(t, CLEAR_DEF, pin)
    out.extend(found)
    if found:
        return out
    calls = t.count(CLEAR_CALL) - 1  # the definition carries the token too
    if calls != CLEAR_CALL_SITES:
        out.append(f"{SOURCE}: expected exactly {CLEAR_CALL_SITES} calls of `{CLEAR_CALL}...)`"
                   f" (chain_due_locked twice, sweep_locked once for a watch that is not Idle,"
                   f" reconcile_probe_launches_locked once for a launched event verification),"
                   f" found {calls}: a clear on another path (the Deferred admission backoff, a"
                   f" sleep until due_at) ends an episode this pin does not expect ({pin})")
    for header, name in ((CHAIN_DUE_HEADER, "chain_due_locked"), (SWEEP_HEADER, "sweep_locked"),
                         (RECONCILE_HEADER, "reconcile_probe_launches_locked")):
        body = body_of(t, header)
        if body is None:
            out.append(f"{SOURCE}: cannot find the body of `{header}` ({pin})")
            continue
        flat = re.sub(r"\s+", "", body)
        n = flat.count(CLEAR_CALL)
        want = 2 if name == "chain_due_locked" else 1
        if n != want:
            out.append(f"{SOURCE}: `{name}` must call `{CLEAR_CALL}...)` exactly {want} time(s), found"
                       f" {n} ({pin})")
        if name == "chain_due_locked":
            for text in CLEAR_DUE_RETURNS:
                if text not in flat:
                    out.append(f"{SOURCE}: chain_due_locked must end the episode in the early return"
                               f" `{text}` ({pin})")
            if SLEEP_RETURN not in flat:
                out.append(f"{SOURCE}: chain_due_locked must keep `{SLEEP_RETURN}` WITHOUT a clear: a"
                           f" watch only sleeping until its due time keeps its anchor ({pin})")
        elif name == "sweep_locked":
            if flat.count(CLEAR_SWEEP) != 1:
                out.append(f"{SOURCE}: sweep_locked must hold `{CLEAR_SWEEP}` exactly once, directly"
                           f" before the switch over the probe state, so a watch that is not Idle"
                           f" ends its episode and no switch arm (the Deferred admission backoff"
                           f" included) does ({pin})")
        elif CLEAR_RECONCILE not in flat:
            out.append(f"{SOURCE}: reconcile_probe_launches_locked must end the episode when an"
                       f" event verification launched: `{CLEAR_RECONCILE}` ({pin})")
    return out


def _defined_once(t, header, pin):
    """The problems of a helper header that is not DEFINED exactly once and inline: `body_of`
    reads the first occurrence, so a forward declaration or a second definition would make a pin
    read the wrong body silently."""
    out = []
    count = t.count(header)
    if count != 1:
        out.append(f"{SOURCE}: expected exactly 1 occurrence of `{header}`, found {count}: define"
                   f" it once, inline (a forward declaration or a second definition makes the body"
                   f" lookup read the wrong body) ({pin})")
        return out
    at = t.index(header)
    brace = t.find("{", at)
    semi = t.find(";", at)
    if brace < 0 or (0 <= semi < brace):
        out.append(f"{SOURCE}: `{header}` is only declared here, not defined ({pin})")
    return out


def arm_problems(t):
    """Pin 16 (#9604), over normalised text `t`: a verification never arms, and only an armed
    result reaches a target install."""
    out = []
    pin = "chain pin 16"
    probe = body_of(t, PROBE_HEADER)
    if probe is not None:  # its absence is already reported
        spans = []
        for m in re.finditer(re.escape(VERIFY_GUARD), probe):
            brace = m.end() - 1
            end = matching(probe, brace, "{", "}")
            if end >= 0:
                spans.append((brace, end))
        notifies = [m.start() for m in re.finditer(re.escape(CHAIN_NOTIFY), probe)]
        if len(notifies) != 2:
            out.append(f"{SOURCE}: probe_once must make exactly 2 {CHAIN_NOTIFY} calls, found"
                       f" {len(notifies)} ({pin})")
        for i, at in enumerate(notifies, 1):
            if not any(a < at < b for a, b in spans):
                out.append(f"{SOURCE}: probe_once notify {i} must sit inside `{VERIFY_GUARD}`: a"
                           f" verification registers nothing ({pin})")
        events = [m.start() for m in re.finditer(re.escape(EVENT_CREATE), probe)]
        if len(events) != 1 or not any(a < events[0] < b for a, b in spans):
            out.append(f"{SOURCE}: probe_once must call `{EVENT_CREATE}` exactly once, inside"
                       f" `{VERIFY_GUARD}`: a verification has no use for an event ({pin})")
        writes = [m.start() for m in ARMED_WRITE.finditer(probe)]
        if len(writes) != 2 or not all(
                any(a < w < b and any(a < n < w for n in notifies) for a, b in spans)
                for w in writes):
            out.append(f"{SOURCE}: probe_once must set `r.armed` exactly twice, each inside"
                       f" `{VERIFY_GUARD}` after that block's notify ({pin})")
    seen = {root: 0 for root in VERIFY_FLAG_BY_ROOT}
    for i, m in enumerate(_PROBE_JOB_SITE.finditer(t), 1):
        args = brace_args(t, m.end() - 1)
        if args is None or len(args) <= VERIFY_FLAG_INDEX or args[0] not in VERIFY_FLAG_BY_ROOT:
            out.append(f"{SOURCE}: `ProbeJob{{` site {i} has no readable `is_verification`"
                       f" initialiser ({pin})")
            continue
        seen[args[0]] += 1
        want = VERIFY_FLAG_BY_ROOT[args[0]][0]
        if args[VERIFY_FLAG_INDEX] != want:
            out.append(f"{SOURCE}: `ProbeJob{{` site {i} must pass `{want}` for `is_verification`,"
                       f" found `{args[VERIFY_FLAG_INDEX]}` ({pin})")
    if any(seen[root] != count for root, (_, count) in VERIFY_FLAG_BY_ROOT.items()):
        out.append(f"{SOURCE}: expected 1 arming and 2 re-arm `ProbeJob{{` sites, found {seen}"
                   f" ({pin})")
    if _VERIFY_FLAG_ASSIGN.search(t):
        out.append(f"{SOURCE}: `is_verification` must only be set by the `ProbeJob{{` initialiser,"
                   f" found an assignment ({pin})")

    calls = t.count(CHAIN_NOTIFY)
    if calls != NOTIFY_CALLS:
        out.append(f"{SOURCE}: expected exactly {NOTIFY_CALLS} {CHAIN_NOTIFY} calls in the file"
                   f" (two in probe_once, one in arm_chain), found {calls} ({pin})")
    total = len(ARMED_WRITE.findall(t))
    if total != 2:
        out.append(f"{SOURCE}: expected exactly 2 writes of `armed` on a probe result (both in"
                   f" probe_once), found {total} ({pin})")

    found = _defined_once(t, COMMIT_HEADER, pin)
    out.extend(found)
    commit = None if found else body_of(t, COMMIT_HEADER)
    if commit is not None:
        at = commit.find(COMMIT_REFUSAL)
        end = -1 if at < 0 else matching(commit, at + len(COMMIT_REFUSAL) - 1, "{", "}")
        if end < 0 or "return;" not in commit[at:end]:
            out.append(f"{SOURCE}: commit_locked must refuse an unarmed result with"
                       f" `{COMMIT_REFUSAL} ... return; }}` ({pin})")
        for install in TARGET_INSTALLS:
            where = commit.find(install)
            if where < 0 or end < 0 or where < end or t.count(install) != 1:
                out.append(f"{SOURCE}: `{install}...)` must occur exactly once in the file, in"
                           f" commit_locked, after the refusal of an unarmed result ({pin})")

    found = _defined_once(t, ANCESTOR_VERIFY_HEADER, pin)
    out.extend(found)
    ancestor = None if found else body_of(t, ANCESTOR_VERIFY_HEADER)
    if ancestor is not None and COMMIT_CALL in ancestor:
        out.append(f"{SOURCE}: resolve_ancestor_verify_locked must not call {COMMIT_CALL}: a"
                   f" verification's result holds no notification ({pin})")

    found = _defined_once(t, RESOLVE_PROBE_HEADER, pin)
    out.extend(found)
    resolve = None if found else body_of(t, RESOLVE_PROBE_HEADER)
    if resolve is not None:
        at = resolve.find(CONVERTED)
        end = -1 if at < 0 else matching(resolve, at + len(CONVERTED) - 1, "{", "}")
        commits = [m.start() for m in re.finditer(re.escape(COMMIT_CALL), resolve)]
        if end < 0 or "return;" not in resolve[at:end] or COMMIT_CALL in resolve[at:end] \
                or len(commits) != 1 or commits[0] < end:
            out.append(f"{SOURCE}: in resolve_probe_locked a converted verification must return"
                       f" from `{CONVERTED}` before the one {COMMIT_CALL} call ({pin})")
    return out


def consumer_problems(t):
    """Chain pins 6a (the two helper bodies name no interval and no enablement test) and 6b (each
    helper's call precedes the periodic guard in its Idle case), over normalised text `t`."""
    out = []
    for header in (CHAIN_DUE_HEADER, CHAIN_WAKE_HEADER):
        found = _defined_once(t, header, "chain pin 6a")
        out.extend(found)
        if found:
            continue
        body = body_of(t, header)
        if body is None:
            out.append(f"{SOURCE}: cannot find the body of `{header}` (chain pin 6a)")
            continue
        named = _INTERVAL_NAMES.search(body)
        if named:
            out.append(f"{SOURCE}: the body of `{header}` names `{named.group(0)}`: the chain's due"
                       f" test and wake are functions of the debt and the floor alone, never of the"
                       f" path-verification interval or of the enablement predicate (an interval of"
                       f" zero must neither stage owed debt nor stop the sweeper waking for it)"
                       f" (chain pin 6a)")
    for what, header, call, guard, end in (
        ("sweep_locked", SWEEP_HEADER, "chain_due_locked(", SWEEP_PERIODIC_GUARD, "break;"),
        ("next_wake_locked", NEXT_WAKE_HEADER, "chain_wake_locked(", WAKE_PERIODIC_GUARD, "continue;"),
    ):
        found = _defined_once(t, header, "chain pin 6b")
        out.extend(found)
        if found:
            continue
        body = body_of(t, header)
        idle = slice_between(body, IDLE_CASE, end)
        if idle is None:
            out.append(f"{SOURCE}: cannot find the Idle case (`{IDLE_CASE}` up to `{end}`) of"
                       f" `{header}` (chain pin 6b)")
            continue
        if body.count(IDLE_CASE) != 1:
            out.append(f"{SOURCE}: expected exactly 1 `{IDLE_CASE}` in `{header}`, found"
                       f" {body.count(IDLE_CASE)}: the slice below reads the first one only"
                       f" (chain pin 6b)")
            continue
        # Every call must lead the first guard, so the LAST call is the one compared: a second
        # call planted inside or after the guard cannot hide behind an earlier compliant one.
        at, periodic = idle.rfind(call), idle.find(guard)
        if at < 0:
            out.append(f"{SOURCE}: the Idle case of {what} must call `{call}...)` (chain pin 6b)")
        elif periodic < 0:
            out.append(f"{SOURCE}: cannot find the periodic guard `{guard}` in the Idle case of"
                       f" {what} (chain pin 6b)")
        elif at > periodic:
            out.append(f"{SOURCE}: in the Idle case of {what} every call `{call}...)` must PRECEDE"
                       f" the periodic guard `{guard}`: a call inside or after it makes the chain a"
                       f" function of the interval (chain pin 6b)")
    return out


def _decl_pattern(decl):
    """A declaration token on normalised text, not preceded by an identifier character."""
    return r"(?<![A-Za-z0-9_])" + re.escape(decl)


def swap(src, a, b):
    """Exchange the first `a` and the first `b` (each must be present: a stale pattern fails)."""
    assert a in src and b in src, f"stale swap pattern: {a!r} / {b!r}"
    tmp = "\0swap\0"
    return src.replace(a, tmp, 1).replace(b, a, 1).replace(tmp, b, 1)


def mutate(src, old, new, which="first"):
    """Replace the first, last, n-th (an int, from 0) or every `old`; a pattern that no longer
    matches fails loudly."""
    assert old in src, f"stale mutation pattern: {old!r}"
    if which == "all":
        return src.replace(old, new)
    if isinstance(which, int):
        at = [m.start() for m in re.finditer(re.escape(old), src)]
        assert which < len(at), f"stale mutation pattern: {old!r} occurrence {which}"
        i = at[which]
    else:
        i = src.index(old) if which == "first" else src.rindex(old)
    return src[:i] + new + src[i + len(old):]


def move_before(src, stmt, before):
    """`stmt` removed from where it first is and re-inserted just before the first `before` that
    follows the removal (both must be present: a stale pattern fails loudly)."""
    assert stmt in src and before in src, f"stale move pattern: {stmt!r} / {before!r}"
    removed = src.replace(stmt, "", 1)
    at = removed.index(before)
    return removed[:at] + stmt + "\n        " + removed[at:]


# A small stand-in with the shape the guards give the real file; the self-test shows it clean,
# then plants each violation in it.
GOOD = r'''
class RegKeyHandle {
public:
    void reset(HKEY h = nullptr) {
        if (h_ && h_ != h && !is_predefined_hkey(h_))
            ::RegCloseKey(h_);
        h_ = h;
    }
};
struct ProbeJob {
    ProbeResult operator()() {
        ProbeResult r;
        probe_once(r);
        return r;
    }
    void probe_once(ProbeResult& r) {
        if (!is_verification) {
            r.event.reset(::CreateEventW(nullptr, FALSE, FALSE, nullptr));
        }
        r.stage = "RegOpenKeyExW(target, KEY_NOTIFY)"; // not a call: a literal
        const LONG trc = ::RegOpenKeyExW(root, subkey_w.c_str(), 0, KEY_NOTIFY, &h);
        if (trc == ERROR_SUCCESS) {
            r.key.reset(h);
            if (!is_verification) {
                if (::RegNotifyChangeKeyValue(r.key.get(), FALSE, kNotifyFilter, r.event.get(), TRUE))
                    return;
                r.armed = true;
            }
            return;
        }
        for (;;) {
            HKEY a = nullptr;
            LONG rc = ERROR_SUCCESS;
            if (p.empty())
                a = root; // never open the pseudo-handle
            else
                rc = ::RegOpenKeyExW(root, wp.c_str(), 0, KEY_NOTIFY, &a);
            if (rc == ERROR_SUCCESS) {
                r.key.reset(a);
                if (!is_verification) {
                    if (::RegNotifyChangeKeyValue(r.key.get(), FALSE, kNameOnly, r.event.get(), TRUE))
                        return;
                    r.armed = true;
                }
                return;
            }
        }
    }
    bool confirm(HKEY k) { return ::RegOpenKeyExW(root, subkey_w.c_str(), 0, KEY_NOTIFY, &k) == 0; }
    // The chain arm: its own body, defined once and inline (chain pins 1 to 5).
    void arm_chain(ProbeResult& r) noexcept {
        r.chain_result = ChainResult::Attempted;
        if (r.held_components == 0) {
            r.chain_cause = ChainCause::root; // r.key is read, never written
            return;
        }
        try {
            std::wstring path = subkey_w;
            for (std::uint8_t k = 1; k <= last; ++k) {
                const std::size_t cut = registry_chain::prefix_end(subkey_w, k);
                if (!registry_chain::prefix_cut_usable(subkey_w, cut)) {
                    degrade(ChainCause::denied, ERROR_INVALID_NAME);
                    break; // an empty prefix is never opened
                }
                HKEY h = nullptr;
                const LONG orc = ::RegOpenKeyExW(root, path.c_str(), 0, KEY_NOTIFY, &h);
                RegKeyHandle node;
                if (orc == ERROR_SUCCESS)
                    node.reset(h);
                if (is_predefined_hkey(node.get()))
                    continue;
                const LONG nrc = ::RegNotifyChangeKeyValue(
                    node.get(), FALSE, REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_THREAD_AGNOSTIC,
                    r.chain_event.get(), TRUE /*async*/);
                if (nrc == ERROR_SUCCESS && r.key)
                    r.chain_keys.push_back(std::move(node));
                r.chain_err = static_cast<DWORD>(nrc); // not r.err: a chain failure never fails the result
            }
        } catch (...) {
            r.chain_cause = ChainCause::exhausted;
        }
    }
};
constexpr std::size_t kRegVerifyLaneCap = 4;
class Mechanism {
public:
    // The drain lane takes the std::move of the counter, so it is initialised LAST.
    Mechanism(std::shared_ptr<std::atomic<std::size_t>> f3_counter)
        : probe_lane_(f3_counter, kProbeLaneCap),
          verify_lane_(f3_counter, kRegVerifyLaneCap),
          drain_lane_(std::move(f3_counter), kDrainLaneCap) {}
    // The three ProbeJob construction sites (chain pin 9): 16 initialisers each.
    void watch() {
        job.emplace(ProbeJob{root, std::move(subkey_w), rp->key, core_, w, /*create_wait=*/true,
                             probe_hook_, traversal_budget(), name_hook_, RegKeyHandle{},
                             /*confirm_commit=*/path_verify_interval().count() > 0,
                             /*is_verification=*/false, /*want_chain=*/chain_wanted,
                             /*create_chain_wait=*/chain_wanted, chain_traversal_budget(), chain_hook_});
    }
    void on_fire(RegWatch& w) {
        job.emplace(ProbeJob{w.root, w.subkey_w, w.subkey, core_, &w,
                             /*create_wait=*/w.wait == nullptr, probe_hook_, traversal_budget(),
                             name_hook_, RegKeyHandle{},
                             /*confirm_commit=*/path_verify_interval().count() > 0 && !w.verify_probe,
                             /*is_verification=*/w.verify_probe, /*want_chain=*/chain_wanted,
                             /*create_chain_wait=*/chain_wanted && w.chain_wait == nullptr, chain_traversal_budget(), chain_hook_});
    }
    void sweep(RegWatch& w) {
        work.probe_launches.push_back(
            {w.spark_key, gen_ + 1,
             ProbeJob{w.root, w.subkey_w, w.subkey, core_, &w, /*create_wait=*/w.wait == nullptr,
                      probe_hook_, traversal_budget(), name_hook_, RegKeyHandle{},
                      /*confirm_commit=*/path_verify_interval().count() > 0 && !w.verify_probe,
                      /*is_verification=*/w.verify_probe, /*want_chain=*/chain_wanted,
                      /*create_chain_wait=*/chain_wanted && w.chain_wait == nullptr, chain_traversal_budget(), chain_hook_},
             DetachedLaunch::LaunchFailed, std::nullopt, /*verify=*/w.verify_probe,
             /*event=*/w.verify_probe && w.chain.snap != 0});
    }
    // A verification never arms (chain pin 16): only an armed result reaches a target install, and
    // neither verdict path commits a verification's result.
    void commit_locked(RegWatch& w, ProbeResult res, SweepWork& work) {
        if (!res.armed) {
            work.dead_results.push_back(std::move(res));
            return;
        }
        w.event = std::move(res.event);
        w.open_key = std::move(res.key);
        w.armed = true;
    }
    void resolve_ancestor_verify_locked(RegWatch& w, DetachedResult<ProbeResult>& r) {
        stage_ancestor_rearm_locked(w);
    }
    void resolve_probe_locked(RegWatch& w, SweepWork& work) {
        if (was_verification && w.armed) {
            resolve_verify_locked(w, std::move(r), work);
            return;
        }
        if (r.has_value() && r->ok) {
            if (was_verification) {
                retry_rearm_now_locked(w);
                return;
            }
            commit_locked(w, std::move(*r), work);
        }
    }
    // The harvest tail (chain pins 13 and 14): the install sits under the root-outcome rule, and the
    // Idle write, the settle and the resync flag precede the one allocating push.
    void finish_verify_locked(RegWatch& w, DetachedResult<ProbeResult>& r, SweepWork& work,
                              StrikeGate gate, bool name_undecided, bool path_undecided) {
        const bool decided = gate == StrikeGate::Decided;
        bool installed = false;
        if (r.has_value() && r->ok &&
            registry_chain::root_outcome_admitted(r->held_components, held_is_hive_root(w)) &&
            (decided || r->chain_result == registry_chain::ChainResult::Attempted))
            installed = install_chain_locked(w, *r, work);
        w.probe = ProbeState::Idle;
        const bool stage_resync = event && decided && w.mode == WatchMode::Target;
        if (event) {
            if (decided) {
                if (installed)
                    registry_chain::settle_decided(w.chain, Clock::now(), chain_floor());
                else
                    registry_chain::void_snapshot(w.chain, Clock::now(), chain_floor());
            } else {
                registry_chain::void_snapshot(w.chain, Clock::now(), chain_floor());
            }
        }
        if (stage_resync) {
            w.needs_resync = true;
            w.resync_epoch = ++resync_epoch_;
        }
        if (r.has_value())
            work.dead_results.push_back(std::move(*r));
        if (stage_resync) {
            work.actions.push_back({SweepWork::Action::Kind::Emit, w.spark_key, false, "", w.resync_epoch});
            w.needs_resync = false;
        }
    }
    // The chain install (chain pin 10): defined once, inline. The wait is repointed or disarmed
    // BEFORE the superseded chain is retired, in both branches; the result-side disposal of the
    // keep branch and of a degraded entry (rule 0) is not constrained.
    bool install_chain_locked(RegWatch& w, ProbeResult& res, SweepWork& work) {
        try {
            chain_stage(RegistryChainStage::install);
        } catch (...) {
            work.old_chains.push_back(std::move(res.chain_keys));
            if (res.chain_event)
                work.old_events.push_back(std::move(res.chain_event));
            return false;
        }
        if (res.chain_result == ChainResult::NotAttempted) {
            work.old_chains.push_back(std::move(res.chain_keys));
            return true;
        }
        if (!w.chain_wait && res.chain_wait)
            w.chain_wait = res.chain_wait.release();
        if (res.chain_nodes > 0 && w.chain_wait) {
            ::SetThreadpoolWait(w.chain_wait, res.chain_event.get(), nullptr);
            chain_record(RegistryChainStage::repoint);
        } else if (w.chain_wait) {
            ::SetThreadpoolWait(w.chain_wait, nullptr, nullptr);
            chain_record(RegistryChainStage::disarm);
        }
        chain_record(RegistryChainStage::retire);
        work.old_chains.push_back(std::move(w.chain_keys));
        if (w.chain_event)
            work.old_events.push_back(std::move(w.chain_event));
        w.chain_keys = std::move(res.chain_keys);
        w.chain_event = std::move(res.chain_event);
        return true;
    }
    // The chain consumer (chain pins 6a and 6b): two helpers, each defined once and inline, neither
    // naming an interval or the enablement predicate; each CALLED before the periodic guard of its
    // Idle case, so neither can sit inside the `interval > 0` test.
    static void clear_chain_starvation_locked(RegWatch& w) noexcept {
        w.chain_due_since = {};
        w.chain_starved = false;
        w.chain_starved_warned = false;
    }
    bool chain_due_locked(RegWatch& w, SweepWork& work, Clock::time_point now) {
        if (!w.chain.owed()) {
            clear_chain_starvation_locked(w);
            return false;
        }
        if (!w.armed || w.chain.snap != 0 || w.probe != ProbeState::Idle) {
            clear_chain_starvation_locked(w);
            return false;
        }
        if (now < w.chain.due_at)
            return false;
        if (verify_lane_.active_workers() >= kRegVerifyLaneCap) {
            w.chain.due_at = now + sweep_cadence();
            return false;
        }
        registry_chain::stage(w.chain, now, admission_seed());
        w.verify_probe = true;
        w.probe = ProbeState::Deferred;
        return true;
    }
    void chain_wake_locked(const RegWatch& w, Clock::time_point& wake) const {
        if (w.armed && w.chain.owed() && w.chain.snap == 0)
            wake = std::min(wake, w.chain.due_at);
    }
    Clock::time_point next_wake_locked(Clock::time_point now) const {
        auto wake = now + std::chrono::hours(1);
        const auto verify_interval = path_verify_interval();
        for (const auto& [k, w] : watches_) {
            switch (w->probe) {
            case ProbeState::Pending:
                wake = std::min(wake, now + cadence);
                break;
            case ProbeState::Idle:
                if (w->armed && w->needs_resync)
                    wake = std::min(wake, w->resync_retry_at);
                chain_wake_locked(*w, wake);
                if (w->armed && !w->subkey.empty() && verify_interval.count() > 0)
                    wake = std::min(wake, w->last_verify_at + verify_interval);
                continue;
            }
        }
        return wake;
    }
    void reconcile_probe_launches_locked(SweepWork& work) noexcept {
        for (auto& pl : work.probe_launches) {
            RegWatch* w = nullptr;
            if (pl.event) {
                registry_chain::launched(w->chain, Clock::now());
                chain_verify_launched_.fetch_add(1, std::memory_order_relaxed);
                clear_chain_starvation_locked(*w);
            }
        }
    }
    void sweep_locked(SweepWork& work) {
        for (auto& [k, wp] : watches_) {
            RegWatch& w = *wp;
            if (w.probe != ProbeState::Idle)
                clear_chain_starvation_locked(w);
            switch (w.probe) {
            case ProbeState::Pending:
                break;
            case ProbeState::Deferred:
                break;
            case ProbeState::Idle: {
                if (w.armed && w.needs_resync && now >= w.resync_retry_at)
                    w.needs_resync = false;
                const bool chain_staged = chain_due_locked(w, work, now);
                if (w.armed && !w.subkey.empty() && path_verify_interval().count() > 0 &&
                    now - w.last_verify_at >= path_verify_interval()) {
                    w.last_verify_at = now;
                    if (!chain_staged) {
                        w.verify_probe = true;
                        w.probe = ProbeState::Deferred;
                    }
                }
                break;
            }
            }
        }
    }
private:
    // The three lanes, in the order the real file declares them (pin 7).
    SparkDetachedLane probe_lane_;
    /// Periodic path verifications only. DECLARED BEFORE drain_lane_.
    SparkDetachedLane verify_lane_;
    SparkDetachedLane drain_lane_;
};
std::unique_ptr<ISparkMechanism> make_registry_mechanism(
    std::shared_ptr<std::atomic<std::size_t>> f3_counter, std::chrono::milliseconds pv) {
    return std::make_unique<Mechanism>(std::move(f3_counter), pv);
}
'''


class RegistryRootGuardPin(unittest.TestCase):
    def test_source_is_pinned(self):
        src = (ROOT / SOURCE).read_text(encoding="utf-8")
        self.assertEqual(problems(src), [], HINT)

    def test_stand_in_is_clean(self):
        self.assertEqual(problems(GOOD), [])

    def test_mutations_are_caught(self):
        walk = "rc = ::RegOpenKeyExW(root, wp.c_str(), 0, KEY_NOTIFY, &a);"
        target = "const LONG trc = ::RegOpenKeyExW(root, subkey_w.c_str(), 0, KEY_NOTIFY, &h);"
        guard = "!is_predefined_hkey(h_)"
        cases = {
            "walk opens the root with nullptr":
                mutate(GOOD, "RegOpenKeyExW(root, wp.c_str()", "RegOpenKeyExW(root, nullptr"),
            "walk opens the root through the ternary":
                mutate(GOOD, "RegOpenKeyExW(root, wp.c_str()",
                       "RegOpenKeyExW(root, p.empty() ? nullptr : wp.c_str()"),
            "walk opens the root with NULL":
                mutate(GOOD, "RegOpenKeyExW(root, wp.c_str()", "RegOpenKeyExW(root, NULL"),
            "walk opens the root with an empty literal":
                mutate(GOOD, "RegOpenKeyExW(root, wp.c_str()", 'RegOpenKeyExW(root, L""'),
            "target opens with nullptr":
                mutate(GOOD, "RegOpenKeyExW(root, subkey_w.c_str(), 0, KEY_NOTIFY, &h);",
                       "RegOpenKeyExW(root, nullptr, 0, KEY_NOTIFY, &h);"),
            "a third open in probe_once":
                mutate(GOOD, walk, walk + "\n ::RegOpenKeyExW(root, wp.c_str(), 0, KEY_NOTIFY, &a);"),
            "the walk's open removed":
                mutate(GOOD, walk, "rc = ERROR_SUCCESS;"),
            "the target open removed":
                mutate(GOOD, target, "const LONG trc = ERROR_SUCCESS;"),
            "the open moved out of probe_once":
                mutate(mutate(GOOD, walk, "rc = ERROR_SUCCESS;"), "bool confirm(HKEY k) {",
                       "bool confirm(HKEY k) { ::RegOpenKeyExW(root, wp.c_str(), 0, 0, &k);"),
            "a second RegCloseKey in the file":
                GOOD + "\nvoid other(HKEY k) { ::RegCloseKey(k); }\n",
            "the guard removed from reset":
                mutate(GOOD, " && " + guard, ""),
            "the guard only in a comment":
                mutate(GOOD, " && " + guard, " /* && !is_predefined_hkey(h_) */"),
            "the guard after the close":
                mutate(GOOD, "if (h_ && h_ != h && " + guard + ")\n            ::RegCloseKey(h_);",
                       "::RegCloseKey(h_);\n        if (" + guard + ") {}"),
            "the guard polarity inverted":
                mutate(GOOD, guard, "is_predefined_hkey(h_)"),
            "the guard tests another handle":
                mutate(GOOD, guard, "!is_predefined_hkey(h)"),
            "the guard tests a null handle":
                mutate(GOOD, guard, "!is_predefined_hkey(nullptr)"),
            "the guard made vacuous with || true":
                mutate(GOOD, guard, guard + " || true"),
            "the guard made vacuous with || 1":
                mutate(GOOD, guard, guard + " || 1"),
            "the close left unconditional":
                mutate(GOOD, "if (h_ && h_ != h && " + guard + ")\n            ::RegCloseKey(h_);",
                       "if (" + guard + ") {}\n        ::RegCloseKey(h_);"),
            "reset renamed away":
                mutate(GOOD, "void reset(HKEY h = nullptr)", "void release(HKEY h = nullptr)"),
            "probe_once renamed away":
                mutate(GOOD, "void probe_once(ProbeResult& r)", "void probe_it(ProbeResult& r)"),
            # Pin 7 (A0-2), M34: the lane declaration order that carries the F3 counter hand-off.
            "verify lane declared after the drain lane (M34)":
                swap(GOOD, VERIFY_LANE, DRAIN_LANE),
            "verify lane declaration removed":
                mutate(GOOD, VERIFY_LANE, ""),
            "verify lane declared twice":
                mutate(GOOD, VERIFY_LANE, VERIFY_LANE + "\n    " + VERIFY_LANE),
            "verify lane renamed away":
                mutate(GOOD, VERIFY_LANE, "SparkDetachedLane verify_lane2_;"),
            "drain lane declaration removed":
                mutate(GOOD, DRAIN_LANE, ""),
            "drain lane declared twice":
                mutate(GOOD, DRAIN_LANE, DRAIN_LANE + "\n    " + DRAIN_LANE),
            "the verify lane declaration only in a comment":
                mutate(GOOD, VERIFY_LANE, "// " + VERIFY_LANE),
            # Pin 7 (A0-2), the cap literal and the place of the F3 move (M34 family).
            "verify cap changed to 8":
                mutate(GOOD, "kRegVerifyLaneCap = 4;", "kRegVerifyLaneCap = 8;"),
            "verify cap computed instead of a literal":
                mutate(GOOD, "kRegVerifyLaneCap = 4;", "kRegVerifyLaneCap = 2 + 2;"),
            "verify cap with a suffix":
                mutate(GOOD, "kRegVerifyLaneCap = 4;", "kRegVerifyLaneCap = 4U;"),
            "verify cap definition removed":
                mutate(GOOD, "constexpr std::size_t kRegVerifyLaneCap = 4;\n", ""),
            "verify cap defined twice":
                mutate(GOOD, "constexpr std::size_t kRegVerifyLaneCap = 4;",
                       "constexpr std::size_t kRegVerifyLaneCap = 4;\n"
                       "constexpr std::size_t kRegVerifyLaneCap = 4;"),
            "verify cap defined only in a comment":
                mutate(GOOD, "constexpr std::size_t kRegVerifyLaneCap = 4;",
                       "// constexpr std::size_t kRegVerifyLaneCap = 4;"),
            "the move on the probe lane, the drain lane copying":
                mutate(mutate(GOOD, "probe_lane_(f3_counter,", "probe_lane_(std::move(f3_counter),"),
                       "drain_lane_(std::move(f3_counter),", "drain_lane_(f3_counter,"),
            "the move on the verify lane, the drain lane copying":
                mutate(mutate(GOOD, "verify_lane_(f3_counter,", "verify_lane_(std::move(f3_counter),"),
                       "drain_lane_(std::move(f3_counter),", "drain_lane_(f3_counter,"),
            "a second move on the probe lane":
                mutate(GOOD, "probe_lane_(f3_counter,", "probe_lane_(std::move(f3_counter),"),
            "the drain lane no longer takes the move":
                mutate(GOOD, "drain_lane_(std::move(f3_counter),", "drain_lane_(f3_counter,"),
            "the move only in a comment":
                mutate(GOOD, "drain_lane_(std::move(f3_counter),",
                       "drain_lane_(f3_counter /* std::move(f3_counter) */,"),
            "the drain initialiser removed":
                mutate(GOOD, "drain_lane_(std::move(f3_counter), kDrainLaneCap)", "dummy_(1)"),
            "a stray move of the counter in the constructor body":
                mutate(GOOD, "kDrainLaneCap) {}", "kDrainLaneCap) { auto k = std::move(f3_counter); }"),
            "a stray move of the counter outside the factory":
                GOOD + "\nvoid other(std::shared_ptr<std::atomic<std::size_t>> f3_counter)"
                       " { keep(std::move(f3_counter)); }\n",
        }
        for name, mutated in cases.items():
            with self.subTest(mutation=name):
                self.assertNotEqual(problems(mutated), [], f"mutation not caught: {name}")

    def test_chain_mutations_are_caught(self):
        # Chain pins 1 to 5, 8, 9 and 12 (A-4): each violation planted in the stand-in, which is
        # first shown clean (test_stand_in_is_clean). The mutation numbers (M..) are this gate's own labels.
        open_chain = "::RegOpenKeyExW(root, path.c_str(), 0, KEY_NOTIFY, &h);"
        guard = "if (is_predefined_hkey(node.get()))\n                    continue;"
        notify = "::RegNotifyChangeKeyValue(\n                    node.get(), FALSE,"
        filt = "REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_THREAD_AGNOSTIC"
        site1_tail = "chain_traversal_budget(), chain_hook_});\n    }\n    void on_fire"
        site3_tail = "chain_traversal_budget(), chain_hook_},\n             DetachedLaunch"
        cases = {
            # pin 2, M20: the predefined-handle guard
            "the predefined guard removed from arm_chain (M20)": mutate(GOOD, guard, ""),
            "the predefined guard only in a comment":
                mutate(GOOD, guard, "// " + guard.split("\n")[0] + "\n                    ;"),
            "the predefined guard after the notify":
                mutate(mutate(GOOD, guard, ""), "r.chain_err = static_cast<DWORD>(nrc);",
                       "if (is_predefined_hkey(node.get())) continue;\n"
                       "                r.chain_err = static_cast<DWORD>(nrc);"),
            # pin 1, M21: the node open
            "the node open with nullptr (M21)":
                mutate(GOOD, "RegOpenKeyExW(root, path.c_str()", "RegOpenKeyExW(root, nullptr"),
            "the node open through the ternary (M21)":
                mutate(GOOD, "RegOpenKeyExW(root, path.c_str()",
                       "RegOpenKeyExW(root, p.empty() ? nullptr : path.c_str()"),
            "the node open with an empty literal":
                mutate(GOOD, "RegOpenKeyExW(root, path.c_str()", 'RegOpenKeyExW(root, L""'),
            "a second open in arm_chain": mutate(GOOD, open_chain, open_chain + "\n " + open_chain),
            "the node open removed": mutate(GOOD, open_chain, "const LONG orc2 = 0;"),
            # pin 2, M22: what the notify is armed on
            "the notify armed on the root (M22)":
                mutate(GOOD, notify, "::RegNotifyChangeKeyValue(\n                    root, FALSE,"),
            "the notify armed on a bare handle": mutate(GOOD, notify,
                "::RegNotifyChangeKeyValue(\n                    h, FALSE,"),
            "the notify armed on the shelter key": mutate(GOOD, notify,
                "::RegNotifyChangeKeyValue(\n                    r.key.get(), FALSE,"),
            "a second notify in arm_chain":
                mutate(GOOD, "r.chain_err = static_cast<DWORD>(nrc);",
                       "::RegNotifyChangeKeyValue(node.get(), FALSE, " + filt + ", e, TRUE);"),
            "the notify removed":
                mutate(GOOD, "::RegNotifyChangeKeyValue(", "::RegNotifyChangeKeyValue2(", which="last"),
            # pin 5, M23: non-recursive and NAME-only
            "LAST_SET added to the filter (M23)":
                mutate(GOOD, filt, "REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET"
                                   " | REG_NOTIFY_THREAD_AGNOSTIC"),
            "the subtree flag TRUE (M23)":
                mutate(GOOD, "node.get(), FALSE,", "node.get(), TRUE,"),
            "THREAD_AGNOSTIC dropped from the filter":
                mutate(GOOD, filt, "REG_NOTIFY_CHANGE_NAME"),
            "LAST_SET named only in the body (not in the filter)":
                mutate(GOOD, "r.chain_result = ChainResult::Attempted;",
                       "r.chain_result = ChainResult::Attempted; auto f = REG_NOTIFY_CHANGE_LAST_SET;"),
            # pin 3: the loop never starts at the root
            "the node loop starting at zero": mutate(GOOD, "for (std::uint8_t k = 1;",
                                                     "for (std::uint8_t k = 0;"),
            "the node loop removed": mutate(GOOD, "for (std::uint8_t k = 1;", "for (;"),
            # pin 4, M31: the probe's own result is never written by the chain
            "arm_chain writes r.ok (M31)":
                mutate(GOOD, "r.chain_result = ChainResult::Attempted;", "r.ok = false;"),
            "arm_chain writes r.err":
                mutate(GOOD, "r.chain_result = ChainResult::Attempted;", "r.err = ERROR_ACCESS_DENIED;"),
            "arm_chain writes r.stage":
                mutate(GOOD, "r.chain_result = ChainResult::Attempted;", 'r.stage = "chain";'),
            "arm_chain assigns r.key":
                mutate(GOOD, "r.chain_result = ChainResult::Attempted;", "r.key = RegKeyHandle{};"),
            "arm_chain resets r.key":
                mutate(GOOD, "r.chain_result = ChainResult::Attempted;", "r.key.reset();"),
            # pin 8, M41: the native view
            "a WOW64_32 flag on the node open (M41)":
                mutate(GOOD, "path.c_str(), 0, KEY_NOTIFY", "path.c_str(), 0, KEY_NOTIFY | KEY_WOW64_32KEY"),
            "a WOW64_64 flag on the node open (M41)":
                mutate(GOOD, "path.c_str(), 0, KEY_NOTIFY", "path.c_str(), 0, KEY_NOTIFY | KEY_WOW64_64KEY"),
            "a WOW64 flag on the confirming open":
                mutate(GOOD, "subkey_w.c_str(), 0, KEY_NOTIFY, &k", "subkey_w.c_str(), 0, KEY_NOTIFY | KEY_WOW64_64KEY, &k"),
            # pin 9, M42: the ProbeJob initialiser count
            "the first ProbeJob site with 15 initialisers (M42)":
                mutate(GOOD, site1_tail, "chain_traversal_budget()});\n    }\n    void on_fire"),
            "the last ProbeJob site with 15 initialisers (M42)":
                mutate(GOOD, site3_tail, "chain_traversal_budget()},\n             DetachedLaunch"),
            "a ProbeJob site omitting want_chain and create_chain_wait":
                mutate(GOOD, "/*is_verification=*/w.verify_probe, /*want_chain=*/chain_wanted,\n"
                             "                             /*create_chain_wait=*/chain_wanted && w.chain_wait == nullptr, ",
                       "/*is_verification=*/w.verify_probe, "),
            "a ProbeJob site with 17 initialisers":
                mutate(GOOD, site1_tail, "chain_traversal_budget(), chain_hook_, 0});\n    }\n    void on_fire"),
            "a fourth ProbeJob site":
                GOOD + "\nvoid x() { ProbeJob{1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16}; }\n",
            "a fourth ProbeJob site spelled with a space":
                GOOD + "\nvoid x() { ProbeJob {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16}; }\n",
            "a ProbeJob site removed":
                mutate(GOOD, "job.emplace(ProbeJob{root, std::move(subkey_w)", "job.emplace(ProbeJobX{root, std::move(subkey_w)"),
            # Pin 9, the evasive spellings of a site (g3-qe-2): a named local, with and without `=`.
            "a fourth ProbeJob site, a named local with 15 initialisers":
                GOOD + "\nvoid x() { ProbeJob extra{1,2,3,4,5,6,7,8,9,10,11,12,13,14,15}; }\n",
            "a fourth ProbeJob site, a named local with = and 15 initialisers":
                GOOD + "\nvoid x() { ProbeJob extra = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15}; }\n",
            "a fourth ProbeJob site, a named local with = and no space":
                GOOD + "\nvoid x() { ProbeJob extra={1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16}; }\n",
            # pin 11: the ProbeLaunch initialiser count
            "the ProbeLaunch site with 6 initialisers (the event dropped)":
                mutate(GOOD, "/*event=*/w.verify_probe && w.chain.snap != 0}", "}"),
            "the ProbeLaunch site with 8 initialisers":
                mutate(GOOD, "/*event=*/w.verify_probe && w.chain.snap != 0}", "/*event=*/w.verify_probe && w.chain.snap != 0, 0}"),
            "a second ProbeLaunch site":
                GOOD + "\nvoid x() { work.probe_launches.push_back({1,2,3,4,5,6,7}); }\n",
            "the ProbeLaunch site removed":
                mutate(GOOD, "work.probe_launches.push_back(", "work.probe_launches.append("),
            # Pin 11, the evasive spellings of a site (g3-qe-2): emplace_back, a named local, a
            # temporary, each with a wrong initialiser count.
            "a second ProbeLaunch site through emplace_back(args)":
                GOOD + "\nvoid x() { work.probe_launches.emplace_back(1,2,3,4,5,6); }\n",
            "a second ProbeLaunch site through emplace_back({...})":
                GOOD + "\nvoid x() { work.probe_launches.emplace_back({1,2,3,4,5,6}); }\n",
            "a second ProbeLaunch site, a named local":
                GOOD + "\nvoid x() { ProbeLaunch extra{1,2,3,4,5,6}; keep(extra); }\n",
            "a second ProbeLaunch site, a named local with =":
                GOOD + "\nvoid x() { ProbeLaunch extra = {1,2,3,4,5,6,7}; keep(extra); }\n",
            "a second ProbeLaunch site, a temporary":
                GOOD + "\nvoid x() { work.probe_launches.push_back(ProbeLaunch{1,2,3,4,5,6,7}); }\n",
            "the ProbeLaunch site rewritten as emplace_back(args) with 6":
                mutate(mutate(GOOD, "work.probe_launches.push_back(\n            {w.spark_key,",
                              "work.probe_launches.emplace_back(\n            w.spark_key,"),
                       ",\n             /*event=*/w.verify_probe && w.chain.snap != 0});", ");"),
            # Pin 12: the empty-prefix guard.
            "the cut guard removed from arm_chain":
                mutate(GOOD, "if (!registry_chain::prefix_cut_usable(subkey_w, cut)) {", "if (false) {"),
            "the cut guard polarity inverted":
                mutate(GOOD, "if (!registry_chain::prefix_cut_usable(", "if (registry_chain::prefix_cut_usable("),
            "the cut guard that does not leave the iteration":
                mutate(GOOD, "break; // an empty prefix is never opened", "// an empty prefix is opened anyway"),
            "the cut guard placed after the node open":
                mutate(mutate(GOOD, """                if (!registry_chain::prefix_cut_usable(subkey_w, cut)) {
                    degrade(ChainCause::denied, ERROR_INVALID_NAME);
                    break; // an empty prefix is never opened
                }
""", ""), "RegKeyHandle node;", """if (!registry_chain::prefix_cut_usable(subkey_w, cut)) { break; }
                RegKeyHandle node;"""),
            "the cut guard asked of the next cut (cut + 1)":
                mutate(GOOD, "if (!registry_chain::prefix_cut_usable(subkey_w, cut)) {",
                       "if (!registry_chain::prefix_cut_usable(subkey_w, cut + 1)) {"),
            "the cut guard asked of a constant cut":
                mutate(GOOD, "if (!registry_chain::prefix_cut_usable(subkey_w, cut)) {",
                       "if (!registry_chain::prefix_cut_usable(subkey_w, 1)) {"),
            "the cut guard asked of another path":
                mutate(GOOD, "if (!registry_chain::prefix_cut_usable(subkey_w, cut)) {",
                       "if (!registry_chain::prefix_cut_usable(r.key_name, cut)) {"),
            "the cut guard with an extra conjunct (&& false)":
                mutate(GOOD, "if (!registry_chain::prefix_cut_usable(subkey_w, cut)) {",
                       "if (!registry_chain::prefix_cut_usable(subkey_w, cut) && false) {"),
            "the cut guard with an extra conjunct (&& cut > 5)":
                mutate(GOOD, "if (!registry_chain::prefix_cut_usable(subkey_w, cut)) {",
                       "if (!registry_chain::prefix_cut_usable(subkey_w, cut) && cut > 5) {"),
            "the cut guard extended with a disjunct":
                mutate(GOOD, "if (!registry_chain::prefix_cut_usable(subkey_w, cut)) {",
                       "if (!registry_chain::prefix_cut_usable(subkey_w, cut) || cut == 1) {"),
            "the cut guard only in a comment":
                mutate(GOOD, "if (!registry_chain::prefix_cut_usable(subkey_w, cut)) {",
                       "// if (!registry_chain::prefix_cut_usable(subkey_w, cut)) {\n                if (false) {"),
            "a second cut guard":
                mutate(GOOD, "break; // an empty prefix is never opened", """break; // an empty prefix is never opened
                }
                if (!registry_chain::prefix_cut_usable(subkey_w, cut)) {
                    break;"""),
            # the body lookup itself
            "arm_chain renamed away": mutate(GOOD, CHAIN_HEADER, "void arm_it(ProbeResult& r) noexcept"),
            "arm_chain forward-declared before its definition":
                mutate(GOOD, "struct ProbeJob {", "struct ProbeJob {\n    " + CHAIN_HEADER + ";"),
            "arm_chain defined twice": mutate(GOOD, "struct ProbeJob {", "struct ProbeJob {\n    "
                                              + CHAIN_HEADER + " {}"),
            "arm_chain declared without noexcept": mutate(GOOD, CHAIN_HEADER, "void arm_chain(ProbeResult& r)"),
        }
        # Each mutation must be caught by the pin it targets, not merely by some pin.
        expected = {
            'the predefined guard removed from arm_chain (M20)':
                'chain pin 2',
            'the predefined guard only in a comment':
                'chain pin 2',
            'the predefined guard after the notify':
                'chain pin 2',
            'the node open with nullptr (M21)':
                'chain pin 1',
            'the node open through the ternary (M21)':
                'chain pin 1',
            'the node open with an empty literal':
                'chain pin 1',
            'a second open in arm_chain':
                'chain pin 1',
            'the node open removed':
                'chain pin 1',
            'the notify armed on the root (M22)':
                'chain pin 2',
            'the notify armed on a bare handle':
                'chain pin 2',
            'the notify armed on the shelter key':
                'chain pin 2',
            'a second notify in arm_chain':
                'chain pin 2',
            'the notify removed':
                'chain pin 2',
            'LAST_SET added to the filter (M23)':
                'chain pin 5',
            'the subtree flag TRUE (M23)':
                'chain pin 5',
            'THREAD_AGNOSTIC dropped from the filter':
                'chain pin 5',
            'LAST_SET named only in the body (not in the filter)':
                'chain pin 5',
            'the node loop starting at zero':
                'chain pin 3',
            'the node loop removed':
                'chain pin 3',
            'arm_chain writes r.ok (M31)':
                'chain pin 4',
            'arm_chain writes r.err':
                'chain pin 4',
            'arm_chain writes r.stage':
                'chain pin 4',
            'arm_chain assigns r.key':
                'chain pin 4',
            'arm_chain resets r.key':
                'chain pin 4',
            'a WOW64_32 flag on the node open (M41)':
                'chain pin 8',
            'a WOW64_64 flag on the node open (M41)':
                'chain pin 8',
            'a WOW64 flag on the confirming open':
                'chain pin 8',
            'the first ProbeJob site with 15 initialisers (M42)':
                'chain pin 9',
            'the last ProbeJob site with 15 initialisers (M42)':
                'chain pin 9',
            'a ProbeJob site omitting want_chain and create_chain_wait':
                'chain pin 9',
            'a ProbeJob site with 17 initialisers':
                'chain pin 9',
            'a fourth ProbeJob site':
                'chain pin 9',
            'a fourth ProbeJob site spelled with a space':
                'chain pin 9',
            'a ProbeJob site removed':
                'chain pin 9',
            'the ProbeLaunch site with 6 initialisers (the event dropped)':
                'chain pin 11',
            'the ProbeLaunch site with 8 initialisers':
                'chain pin 11',
            'a second ProbeLaunch site':
                'chain pin 11',
            'the ProbeLaunch site removed':
                'chain pin 11',
            'a fourth ProbeJob site, a named local with 15 initialisers':
                'chain pin 9',
            'a fourth ProbeJob site, a named local with = and 15 initialisers':
                'chain pin 9',
            'a fourth ProbeJob site, a named local with = and no space':
                'chain pin 9',
            'a second ProbeLaunch site through emplace_back(args)':
                'chain pin 11',
            'a second ProbeLaunch site through emplace_back({...})':
                'chain pin 11',
            'a second ProbeLaunch site, a named local':
                'chain pin 11',
            'a second ProbeLaunch site, a named local with =':
                'chain pin 11',
            'a second ProbeLaunch site, a temporary':
                'chain pin 11',
            'the ProbeLaunch site rewritten as emplace_back(args) with 6':
                'chain pin 11',
            'the cut guard removed from arm_chain':
                'chain pin 12',
            'the cut guard polarity inverted':
                'chain pin 12',
            'the cut guard that does not leave the iteration':
                'chain pin 12',
            'the cut guard placed after the node open':
                'chain pin 12',
            'the cut guard asked of the next cut (cut + 1)':
                'chain pin 12',
            'the cut guard asked of a constant cut':
                'chain pin 12',
            'the cut guard asked of another path':
                'chain pin 12',
            'the cut guard with an extra conjunct (&& false)':
                'chain pin 12',
            'the cut guard with an extra conjunct (&& cut > 5)':
                'chain pin 12',
            'the cut guard extended with a disjunct':
                'chain pin 12',
            'the cut guard only in a comment':
                'chain pin 12',
            'a second cut guard':
                'chain pin 12',
            'arm_chain renamed away':
                'chain pin 1',
            'arm_chain forward-declared before its definition':
                'chain pin 1',
            'arm_chain defined twice':
                'chain pin 1',
            'arm_chain declared without noexcept':
                'chain pin 1',
        }
        self.assertEqual(set(cases), set(expected), "every chain mutation names its pin")
        for name, mutated in cases.items():
            with self.subTest(mutation=name):
                found = problems(mutated)
                self.assertNotEqual(found, [], f"mutation not caught: {name}")
                self.assertIn(expected[name], " ".join(found), f"caught by the wrong pin: {name}")

    def test_install_mutations_are_caught(self):
        # Chain pin 10 (A-5), M35: the order of the repoint/disarm and the watch-side retire in
        # the chain install, each violation planted in the stand-in (first shown clean by
        # test_stand_in_is_clean). The expected text names the part of the pin that must catch it.
        retire_keys = "work.old_chains.push_back(std::move(w.chain_keys));"
        retire_event = "if (w.chain_event)\n            work.old_events.push_back(std::move(w.chain_event));"
        retire_block = ("chain_record(RegistryChainStage::retire);\n        " + retire_keys + "\n        "
                        + retire_event + "\n")
        first_branch = "if (res.chain_nodes > 0 && w.chain_wait) {"
        disarm_call = "::SetThreadpoolWait(w.chain_wait, nullptr, nullptr);"
        repoint_call = "::SetThreadpoolWait(w.chain_wait, res.chain_event.get(), nullptr);"
        keep_branch = "if (!w.chain_wait && res.chain_wait)"

        moved = move_before

        cases = {
            # M35: the retire ahead of the repoint/disarm (both statements, either branch)
            "both retire statements moved ahead of both branches (M35)":
                (moved(GOOD, retire_block, first_branch), "precede the first retire statement"),
            "the keys retire moved ahead of both branches (M35)":
                (moved(GOOD, retire_keys, first_branch), "precede the first retire statement"),
            "the event retire moved ahead of both branches (M35)":
                (moved(GOOD, retire_event, first_branch), "precede the first retire statement"),
            "the keys retire moved into the disarm branch, ahead of its wait call (M35)":
                (moved(GOOD, retire_keys, disarm_call), "precede the first retire statement"),
            "the event retire moved ahead of the keep branch":
                (moved(GOOD, retire_event, keep_branch), "precede the first retire statement"),
            # M35: a second retire statement planted ahead of the disarm branch
            "a second keys retire planted ahead of the disarm call (M35)":
                (mutate(GOOD, disarm_call, retire_keys + "\n            " + disarm_call),
                 "exactly 1 `old_chains.push_back(std::move(w.chain_keys))`"),
            "a second keys retire planted ahead of the repoint call (M35)":
                (mutate(GOOD, repoint_call, retire_keys + "\n            " + repoint_call),
                 "exactly 1 `old_chains.push_back(std::move(w.chain_keys))`"),
            "a second event retire planted ahead of the disarm call (M35)":
                (mutate(GOOD, disarm_call, retire_event + "\n            " + disarm_call),
                 "exactly 1 `old_events.push_back(std::move(w.chain_event))`"),
            "the keys retire duplicated after the first":
                (mutate(GOOD, retire_keys, retire_keys + "\n        " + retire_keys),
                 "exactly 1 `old_chains.push_back(std::move(w.chain_keys))`"),
            # the counts of the wait calls
            "a third SetThreadpoolWait in the install":
                (mutate(GOOD, disarm_call, disarm_call + "\n            " + disarm_call),
                 "exactly 2 SetThreadpoolWait("),
            "the disarm call removed":
                (mutate(GOOD, disarm_call, "(void)0;"), "exactly 2 SetThreadpoolWait("),
            "the repoint call removed":
                (mutate(GOOD, repoint_call, "(void)0;"), "exactly 2 SetThreadpoolWait("),
            "the repoint call only in a comment":
                (mutate(GOOD, repoint_call, "// " + repoint_call + "\n            ;"),
                 "exactly 2 SetThreadpoolWait("),
            # the exact spelling of the two watch-side statements
            "the keys retire spelled with emplace_back":
                (mutate(GOOD, retire_keys, "work.old_chains.emplace_back(std::move(w.chain_keys));"),
                 "exactly 1 `old_chains.push_back(std::move(w.chain_keys))`"),
            "the event retire spelled with spaces inside the move":
                (mutate(GOOD, "std::move(w.chain_event));", "std::move( w.chain_event ));"),
                 "exactly 1 `old_events.push_back(std::move(w.chain_event))`"),
            "the keys retire only in a comment":
                (mutate(GOOD, retire_keys, "// " + retire_keys + "\n        ;"),
                 "exactly 1 `old_chains.push_back(std::move(w.chain_keys))`"),
            "the event retire through a helper":
                (mutate(GOOD, retire_event, "retire_event(w, work);"),
                 "exactly 1 `old_events.push_back(std::move(w.chain_event))`"),
            # the body lookup itself
            "the install renamed away":
                (mutate(GOOD, INSTALL_HEADER, "bool install_it(RegWatch& w, ProbeResult& res, SweepWork& work)"),
                 "chain pin 10"),
            "the install forward-declared before its definition":
                (mutate(GOOD, "struct ProbeJob {", INSTALL_HEADER + ";\nstruct ProbeJob {"),
                 "expected exactly 1 occurrence"),
            "the install defined twice":
                (mutate(GOOD, "struct ProbeJob {", INSTALL_HEADER + " { return true; }\nstruct ProbeJob {"),
                 "expected exactly 1 occurrence"),
            "the install declared with another parameter list":
                (mutate(GOOD, INSTALL_HEADER, "bool install_chain_locked(RegWatch& w, ProbeResult& res)"),
                 "chain pin 10"),
        }
        for name, (mutated, text) in cases.items():
            with self.subTest(mutation=name):
                found = problems(mutated)
                self.assertNotEqual(found, [], f"mutation not caught: {name}")
                joined = " ".join(found)
                self.assertIn("chain pin 10", joined, f"not caught by pin 10: {name}")
                self.assertIn(text, joined, f"caught by the wrong part of pin 10: {name}")

    def test_install_allowed_shapes_stay_clean(self):
        # What pin 10 must NOT flag: the result-side disposal (rule 0) anywhere in the body, ahead
        # of any wait call, and the names of the calls in literals and comments.
        disposal = "work.old_chains.push_back(std::move(res.chain_keys));"
        ahead = mutate(GOOD, "if (res.chain_nodes > 0 && w.chain_wait) {",
                       disposal + "\n        if (res.chain_event)\n"
                       "            work.old_events.push_back(std::move(res.chain_event));\n"
                       "        if (res.chain_nodes > 0 && w.chain_wait) {")
        self.assertEqual(problems(ahead), [])
        noisy = mutate(GOOD, "chain_record(RegistryChainStage::retire);",
                       '// ::SetThreadpoolWait(w.chain_wait, nullptr, nullptr); old_chains.push_back(std::move(w.chain_keys))\n'
                       '        const char* s = "SetThreadpoolWait( old_events.push_back(std::move(w.chain_event))";\n'
                       "        chain_record(RegistryChainStage::retire);")
        self.assertEqual(problems(noisy), [])

    def test_consumer_mutations_are_caught(self):
        # Chain pins 6a and 6b (A-6b), M11 and its family, each violation planted in the stand-in
        # (first shown clean by test_stand_in_is_clean). The expected text names the pin and the
        # part of it that must catch the mutation.
        due_call = "const bool chain_staged = chain_due_locked(w, work, now);"
        wake_call = "chain_wake_locked(*w, wake);"
        sweep_guard = ("if (w.armed && !w.subkey.empty() && path_verify_interval().count() > 0 &&\n"
                       "                    now - w.last_verify_at >= path_verify_interval()) {")
        wake_guard = "if (w->armed && !w->subkey.empty() && verify_interval.count() > 0)"
        due_def = "bool chain_due_locked(RegWatch& w, SweepWork& work, Clock::time_point now) {"
        wake_def = "void chain_wake_locked(const RegWatch& w, Clock::time_point& wake) const {"
        due_test = "if (!w.chain.owed()) {"
        wake_test = "if (w.armed && w.chain.owed() && w.chain.snap == 0)"
        no_stage = "const bool chain_staged = false;"
        sweep_def = "void sweep_locked(SweepWork& work) {"
        cases = {
            # 6b, M11: the sweep's call inside the periodic guard, or after it, or gone
            "the due call moved inside the periodic guard (M11)":
                (mutate(mutate(GOOD, due_call, no_stage), "w.last_verify_at = now;",
                        "w.last_verify_at = now;\n                    chain_due_locked(w, work, now);"),
                 "must PRECEDE the periodic guard `path_verify_interval().count() > 0`"),
            "the due call moved after the periodic guard (M11)":
                (mutate(mutate(GOOD, due_call, no_stage), "                break;\n            }\n            }\n        }\n    }\nprivate:",
                        "                chain_due_locked(w, work, now);\n                break;\n            }\n            }\n        }\n    }\nprivate:"),
                 "must PRECEDE the periodic guard `path_verify_interval().count() > 0`"),
            "the due call gated by the interval (M11)":
                (mutate(GOOD, due_call,
                        "const bool chain_staged = path_verify_interval().count() > 0 && chain_due_locked(w, work, now);"),
                 "must PRECEDE the periodic guard `path_verify_interval().count() > 0`"),
            "the due call removed":
                (mutate(GOOD, due_call, no_stage), "must call `chain_due_locked(...)`"),
            "the due call only in a comment":
                (mutate(GOOD, due_call, "const bool chain_staged = false; // chain_due_locked(w, work, now);"),
                 "must call `chain_due_locked(...)`"),
            # 6b, M11: the wake clause
            "the wake call moved inside the periodic guard (M11)":
                (mutate(mutate(GOOD, wake_call, ""), "wake = std::min(wake, w->last_verify_at + verify_interval);",
                        "{ chain_wake_locked(*w, wake); wake = std::min(wake, w->last_verify_at + verify_interval); }"),
                 "must PRECEDE the periodic guard `verify_interval.count() > 0`"),
            "the wake call moved after the periodic guard (M11)":
                (mutate(mutate(GOOD, wake_call, ""), "w->last_verify_at + verify_interval);\n                continue;\n",
                        "w->last_verify_at + verify_interval);\n                chain_wake_locked(*w, wake);\n                continue;\n"),
                 "must PRECEDE the periodic guard `verify_interval.count() > 0`"),
            "the wake call gated by the interval (M11)":
                (mutate(GOOD, wake_call, "if (verify_interval.count() > 0) chain_wake_locked(*w, wake);"),
                 "must PRECEDE the periodic guard `verify_interval.count() > 0`"),
            "the wake call removed":
                (mutate(GOOD, wake_call, ""), "must call `chain_wake_locked(...)`"),
            "the wake call only in a comment":
                (mutate(GOOD, wake_call, "// chain_wake_locked(*w, wake);"), "must call `chain_wake_locked(...)`"),
            "the Idle case of sweep_locked renamed away":
                (mutate(GOOD, "case ProbeState::Idle: {", "case ProbeState::Quiet: {"), "cannot find the Idle case"),
            "the Idle case of next_wake_locked without its exit":
                (mutate(GOOD, "w->last_verify_at + verify_interval);\n                continue;\n",
                        "w->last_verify_at + verify_interval);\n                (void)0;\n"), "cannot find the Idle case"),
            "the periodic guard of the sweep renamed (a stale pin)":
                (mutate(GOOD, sweep_guard, "if (w.armed && interval_on(w)) {"), "cannot find the periodic guard"),
            # 6a, M11: the helper bodies name an interval or the enablement predicate
            "the due test reading path_verify_interval (6a)":
                (mutate(GOOD, due_test, "if (path_verify_interval().count() <= 0 || !w.chain.owed()) {"),
                 "the body of `bool chain_due_locked(` names `verify_interval`"),
            "the due test reading verify_interval (6a)":
                (mutate(GOOD, due_test, "if (verify_interval.count() <= 0 || !w.chain.owed()) {"),
                 "the body of `bool chain_due_locked(` names `verify_interval`"),
            "the due test reading path_verify_ms_ (6a)":
                (mutate(GOOD, due_test, "if (path_verify_ms_.load() <= 0 || !w.chain.owed()) {"),
                 "the body of `bool chain_due_locked(` names `path_verify_ms_`"),
            "the due test consulting chain_enabled (6a)":
                (mutate(GOOD, due_test, "if (!chain_enabled(w) || !w.chain.owed()) {"),
                 "the body of `bool chain_due_locked(` names `chain_enabled(`"),
            "the wake reading verify_interval (6a)":
                (mutate(GOOD, wake_test, "if (verify_interval_ms() > 0 && w.armed && w.chain.owed() && w.chain.snap == 0)"),
                 "the body of `void chain_wake_locked(` names `verify_interval`"),
            "the wake reading path_verify_interval (6a)":
                (mutate(GOOD, wake_test, "if (path_verify_interval().count() > 0 && w.armed && w.chain.owed() && w.chain.snap == 0)"),
                 "the body of `void chain_wake_locked(` names `verify_interval`"),
            "the wake consulting chain_enabled (6a)":
                (mutate(GOOD, wake_test, "if (chain_enabled(w) && w.armed && w.chain.owed() && w.chain.snap == 0)"),
                 "the body of `void chain_wake_locked(` names `chain_enabled(`"),
            # 6a: the body lookup itself
            "the due helper renamed away":
                (mutate(GOOD, due_def, "bool chain_due_now(RegWatch& w, SweepWork& work, Clock::time_point now) {"),
                 "expected exactly 1 occurrence of `bool chain_due_locked(`"),
            "the wake helper renamed away":
                (mutate(GOOD, wake_def, "void chain_wake_now(const RegWatch& w, Clock::time_point& wake) const {"),
                 "expected exactly 1 occurrence of `void chain_wake_locked(`"),
            "the due helper forward-declared before its definition":
                (mutate(GOOD, "class Mechanism {\npublic:", "class Mechanism {\npublic:\n    bool chain_due_locked(RegWatch&, SweepWork&, Clock::time_point);"),
                 "expected exactly 1 occurrence of `bool chain_due_locked(`"),
            "the wake helper forward-declared before its definition":
                (mutate(GOOD, "class Mechanism {\npublic:", "class Mechanism {\npublic:\n    void chain_wake_locked(const RegWatch&, Clock::time_point&) const;"),
                 "expected exactly 1 occurrence of `void chain_wake_locked(`"),
            "the due helper defined twice":
                (mutate(GOOD, due_def, "bool chain_due_locked(RegWatch& w, SweepWork& work, Clock::time_point now) { return false; }\n    " + due_def),
                 "expected exactly 1 occurrence of `bool chain_due_locked(`"),
            "the due helper only declared (the definition elsewhere under another name)":
                (mutate(GOOD, due_def, "bool chain_due_locked(RegWatch& w, SweepWork& work, Clock::time_point now);\n    bool other(RegWatch& w) {"),
                 "is only declared here, not defined"),
            # 6b: the two functions whose Idle cases are read (qe-8): each defined once, one Idle
            # case, every call before the guard, and a token in a comment or a string counts for nothing
            "sweep_locked forward-declared before its definition":
                (mutate(GOOD, "class Mechanism {\npublic:", "class Mechanism {\npublic:\n    void sweep_locked(SweepWork& work);"),
                 "expected exactly 1 occurrence of `void sweep_locked(SweepWork& work)`"),
            "next_wake_locked forward-declared before its definition":
                (mutate(GOOD, "class Mechanism {\npublic:", "class Mechanism {\npublic:\n    Clock::time_point next_wake_locked(Clock::time_point now) const;"),
                 "expected exactly 1 occurrence of `Clock::time_point next_wake_locked(Clock::time_point now) const`"),
            "sweep_locked defined twice":
                (mutate(GOOD, sweep_def, "void sweep_locked(SweepWork& work) {}\n    " + sweep_def),
                 "expected exactly 1 occurrence of `void sweep_locked(SweepWork& work)`"),
            "sweep_locked only declared (the definition elsewhere under another name)":
                (mutate(GOOD, sweep_def, "void sweep_locked(SweepWork& work);\n    void other(SweepWork& work) {"),
                 "is only declared here, not defined"),
            "the sweep's Idle case present twice":
                (mutate(GOOD, "                break;\n            }\n            }\n        }\n    }\nprivate:",
                        "                break;\n            }\n            case ProbeState::Idle: { break; }\n            }\n        }\n    }\nprivate:"),
                 "expected exactly 1 `case ProbeState::Idle:`"),
            "a second due call inside the periodic guard beside the compliant first one":
                (mutate(GOOD, "w.last_verify_at = now;", "w.last_verify_at = now;\n                    chain_due_locked(w, work, now);"),
                 "every call `chain_due_locked(...)` must PRECEDE the periodic guard `path_verify_interval().count() > 0`"),
            "a second wake call after the periodic guard beside the compliant first one":
                (mutate(GOOD, "w->last_verify_at + verify_interval);\n                continue;\n",
                        "w->last_verify_at + verify_interval);\n                chain_wake_locked(*w, wake);\n                continue;\n"),
                 "every call `chain_wake_locked(...)` must PRECEDE the periodic guard `verify_interval.count() > 0`"),
            "the due call only in a string literal":
                (mutate(GOOD, due_call, 'const bool chain_staged = false; const char* s = "chain_due_locked(w, work, now)";'),
                 "must call `chain_due_locked(...)`"),
            "the sweep's periodic guard only in a comment":
                (mutate(GOOD, sweep_guard, "// path_verify_interval().count() > 0\n                if (w.armed && interval_on(w)) {"),
                 "cannot find the periodic guard"),
        }
        for name, (mutated, text) in cases.items():
            with self.subTest(mutation=name):
                found = problems(mutated)
                self.assertNotEqual(found, [], f"mutation not caught: {name}")
                joined = " ".join(found)
                self.assertTrue("chain pin 6a" in joined or "chain pin 6b" in joined,
                                f"not caught by pin 6a or 6b: {name}")
                self.assertIn(text, joined, f"caught by the wrong part of pins 6a/6b: {name}")

    def test_consumer_allowed_shapes_stay_clean(self):
        # What pins 6a and 6b must NOT flag: the names in comments and literals, an interval used
        # OUTSIDE the two helper bodies (the periodic guard itself), a helper call in a nested
        # branch that still precedes the periodic guard, and the stage call spelled across lines.
        noisy = mutate(GOOD, "registry_chain::stage(w.chain, now, admission_seed());",
                       "// path_verify_interval() is not read here; chain_enabled( neither\n"
                       '        const char* s = "verify_interval path_verify_ms_ chain_enabled(";\n'
                       "        registry_chain::stage(w.chain, now,\n                              admission_seed());")
        self.assertEqual(problems(noisy), [])
        nested = mutate(GOOD, "const bool chain_staged = chain_due_locked(w, work, now);",
                        "bool chain_staged = false;\n                if (w.armed) {\n"
                        "                    chain_staged = chain_due_locked(w, work, now);\n                }")
        self.assertEqual(problems(nested), [])
        # The guard's own text in a comment and in a string, ahead of the real call, moves nothing.
        decoy = mutate(GOOD, "const bool chain_staged = chain_due_locked(w, work, now);",
                       "// path_verify_interval().count() > 0 is tested below\n"
                       '                const char* g = "path_verify_interval().count() > 0";\n'
                       "                const bool chain_staged = chain_due_locked(w, work, now);")
        self.assertEqual(problems(decoy), [])

    def test_construction_spellings_that_conform_stay_clean(self):
        # The widened site patterns must not flag a conforming site spelled another way: the
        # one ProbeLaunch site as emplace_back({...}) or as a temporary, and the type's own
        # definition (`struct ProbeJob {`, `struct ProbeLaunch {`) is not a construction site.
        brace = "work.probe_launches.push_back(\n            {w.spark_key,"
        self.assertEqual(problems(mutate(GOOD, brace, "work.probe_launches.emplace_back(\n            {w.spark_key,")), [])
        self.assertEqual(problems(mutate(GOOD, brace, "work.probe_launches.push_back(\n            ProbeLaunch{w.spark_key,")), [])
        self.assertEqual(problems(mutate(GOOD, "struct ProbeJob {", "struct ProbeJob {\n    ProbeJob() = default;\n")), [])
        self.assertEqual(problems(GOOD + "\nstruct ProbeLaunch { int a; };\nstd::vector<ProbeLaunch> v;\n"), [])

    def test_finish_mutations_are_caught(self):
        # Chain pins 13 and 14 (g4-up-1, g3-qe-4), each violation planted in the stand-in (first
        # shown clean by test_stand_in_is_clean). The expected text names the pin that must catch it.
        guard = "registry_chain::root_outcome_admitted(r->held_components, held_is_hive_root(w)) &&\n            "
        idle = "        w.probe = ProbeState::Idle;\n"
        push = ('work.actions.push_back({SweepWork::Action::Kind::Emit, w.spark_key, false, "", '
                'w.resync_epoch});')
        cases = {
            "the root-outcome guard removed":
                (mutate(GOOD, guard, ""), "chain pin 13"),
            "the root-outcome guard negated":
                (mutate(GOOD, "registry_chain::root_outcome_admitted(", "!registry_chain::root_outcome_admitted("),
                 "chain pin 13"),
            "the root-outcome guard made a disjunction":
                (mutate(GOOD, guard, "(registry_chain::root_outcome_admitted(r->held_components, "
                                     "held_is_hive_root(w)) || decided) &&\n            "), "chain pin 13"),
            "the root-outcome guard kept as a conjunct under a trailing disjunction":
                (mutate(GOOD, "(decided || r->chain_result == registry_chain::ChainResult::Attempted))\n"
                              "            installed = install_chain_locked(",
                        "(decided || r->chain_result == registry_chain::ChainResult::Attempted) ||\n"
                        "            (decided || r->chain_result == registry_chain::ChainResult::Attempted))\n"
                        "            installed = install_chain_locked("), "chain pin 13"),
            "the root-outcome guard made vacuous":
                (mutate(GOOD, "root_outcome_admitted(r->held_components, held_is_hive_root(w))",
                        "root_outcome_admitted(r->held_components, true)"), "chain pin 13"),
            "the root-outcome guard on another count":
                (mutate(GOOD, "root_outcome_admitted(r->held_components,", "root_outcome_admitted(1,"),
                 "chain pin 13"),
            "the root-outcome guard only in a comment":
                (mutate(GOOD, guard, "/* " + guard.strip().rstrip("&").strip() + " */ "), "chain pin 13"),
            "a second, unguarded install call":
                (mutate(GOOD, idle, "        installed = install_chain_locked(w, *r, work);\n" + idle),
                 "chain pin 13"),
            "the install call removed":
                (mutate(GOOD, "installed = install_chain_locked(w, *r, work);", "installed = true;"),
                 "chain pin 13"),
            "finish_verify_locked forward-declared":
                (mutate(GOOD, "struct ProbeJob {", "struct ProbeJob {\n    " + FINISH_HEADER
                        + "RegWatch& w);"), "chain pin 13"),
            "finish_verify_locked renamed away":
                (mutate(GOOD, "void finish_verify_locked(", "void finish_it_locked("), "chain pin 13"),
            # Pin 14, M9: every scalar write and non-throwing move precedes the allocating push.
            "the Idle write moved after the allocating push":
                (mutate(mutate(GOOD, idle, ""), push, push + " w.probe = ProbeState::Idle;"),
                 "chain pin 14"),
            "the settle moved after the allocating push":
                (mutate(mutate(GOOD, "registry_chain::settle_decided(w.chain, Clock::now(), chain_floor());", ""),
                        push, push + " registry_chain::settle_decided(w.chain, Clock::now(), chain_floor());"),
                 "chain pin 14"),
            "the void moved after the allocating push":
                (mutate(mutate(GOOD, "registry_chain::void_snapshot(w.chain, Clock::now(), chain_floor());", "", "last"),
                        push, push + " registry_chain::void_snapshot(w.chain, Clock::now(), chain_floor());"),
                 "chain pin 14"),
            "the resync flag moved after the allocating push":
                (mutate(mutate(GOOD, "            w.needs_resync = true;\n", ""), push,
                        push + " w.needs_resync = true;"), "chain pin 14"),
            "the resync epoch moved after the allocating push":
                (mutate(mutate(GOOD, "            w.resync_epoch = ++resync_epoch_;\n", ""), push,
                        push + " w.resync_epoch = ++resync_epoch_;"), "chain pin 14"),
            "the Idle write removed":
                (mutate(GOOD, idle, ""), "chain pin 14"),
            "a second allocating push":
                (mutate(GOOD, push, push + " " + push), "chain pin 14"),
        }
        for name, (mutated, pin) in cases.items():
            with self.subTest(mutation=name):
                found = problems(mutated)
                self.assertNotEqual(found, [], f"mutation not caught: {name}")
                self.assertIn(pin, " ".join(found), f"caught by the wrong pin: {name}")

    def test_chain_allowed_shapes_stay_clean(self):
        # Things the chain pins must NOT flag: a READ of r.key, `r.key == x`, a name that only
        # begins like a result field, chain_err/chain_* fields, literals and comments.
        reads = mutate(GOOD, "r.chain_result = ChainResult::Attempted;",
                       "r.chain_result = ChainResult::Attempted; if (r.key == nullptr) {} "
                       "const bool had = bool(r.key); r.chain_nodes = 0; r.chain_cause = X; "
                       'const char* s = "r.ok = false; KEY_WOW64_32KEY RegOpenKeyExW(root, nullptr"; '
                       "// r.err = 1; LAST_SET\n")
        self.assertEqual(problems(reads), [])

    def test_real_source_guard_mutations_are_caught(self):
        # The same polarity and vacuity mutations, planted in memory in the real file (the file
        # on disk is never touched). The unmutated file is shown clean first.
        src = (ROOT / SOURCE).read_text(encoding="utf-8")
        self.assertEqual(problems(src), [], HINT)
        guard = "h_ != h && !is_predefined_hkey(h_)"
        cases = {
            "inverted polarity": mutate(src, guard, "h_ != h && is_predefined_hkey(h_)"),
            "|| true appended": mutate(src, guard, guard + " || true"),
            "guard removed": mutate(src, " && " + "!is_predefined_hkey(h_)", ""),
            "guard tests another handle": mutate(src, guard, "h_ != h && !is_predefined_hkey(h)"),
            # Pin 7 (A0-2), M34, planted in the real declarations.
            "verify lane declared after the drain lane (M34)":
                swap(src, VERIFY_LANE, DRAIN_LANE),
            "verify lane declaration removed": mutate(src, VERIFY_LANE, ""),
            "verify lane declared twice": mutate(src, VERIFY_LANE, VERIFY_LANE + " " + VERIFY_LANE),
            "verify cap changed to 8": mutate(src, "kRegVerifyLaneCap = 4;", "kRegVerifyLaneCap = 8;"),
            "the move on the probe lane, the drain lane copying":
                mutate(mutate(src, "probe_lane_(f3_counter,", "probe_lane_(std::move(f3_counter),"),
                       "drain_lane_(std::move(f3_counter),", "drain_lane_(f3_counter,"),
            "a second move on the verify lane":
                mutate(src, "verify_lane_(f3_counter,", "verify_lane_(std::move(f3_counter),"),
        }
        for name, mutated in cases.items():
            with self.subTest(mutation=name):
                self.assertNotEqual(problems(mutated), [], f"mutation not caught: {name}")

    def test_real_source_chain_mutations_are_caught(self):
        # The chain mutations planted in memory in the real file (the file on disk is never
        # touched), each caught by the pin it targets. The unmutated file is shown clean first.
        src = (ROOT / SOURCE).read_text(encoding="utf-8")
        self.assertEqual(problems(src), [], HINT)
        attempted = "r.chain_result = registry_chain::ChainResult::Attempted;"
        open_node = "RegOpenKeyExW(root, path.c_str(), 0, KEY_NOTIFY,"
        # Pin 10: the real install's own statements (raw text, spelled as the source spells them).
        retire_keys = "work.old_chains.push_back(std::move(w.chain_keys));"
        retire_event = ("if (w.chain_event)\n            "
                        "work.old_events.push_back(std::move(w.chain_event));")
        first_branch = "if (res.chain_nodes > 0 && w.chain_wait) {"
        disarm_call = "::SetThreadpoolWait(w.chain_wait, nullptr, nullptr);"
        repoint_call = "::SetThreadpoolWait(w.chain_wait, res.chain_event.get(), nullptr);"
        cases = {
            "the predefined guard removed from arm_chain (M20)":
                (mutate(src, "if (is_predefined_hkey(node.get())) {", "if (false) {"),
                 "chain pin 2"),
            "the node open with nullptr (M21)":
                (mutate(src, "RegOpenKeyExW(root, path.c_str()", "RegOpenKeyExW(root, nullptr"),
                 "chain pin 1"),
            "a second node open (M21)":
                (mutate(src, attempted, attempted + " ::" + open_node + " nullptr);"),
                 "chain pin 1"),
            "the notify armed on the root (M22)":
                (mutate(src, "node.get(), FALSE, REG_NOTIFY_CHANGE_NAME",
                        "root, FALSE, REG_NOTIFY_CHANGE_NAME"), "chain pin 2"),
            "the notify armed on the shelter key":
                (mutate(src, "node.get(), FALSE, REG_NOTIFY_CHANGE_NAME",
                        "r.key.get(), FALSE, REG_NOTIFY_CHANGE_NAME"), "chain pin 2"),
            "LAST_SET added to the filter (M23)":
                (mutate(src, "node.get(), FALSE, REG_NOTIFY_CHANGE_NAME |",
                        "node.get(), FALSE, REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET |"),
                 "chain pin 5"),
            "the subtree flag TRUE (M23)":
                (mutate(src, "node.get(), FALSE,", "node.get(), TRUE,"), "chain pin 5"),
            "the node loop starting at zero":
                (mutate(src, "for (std::uint8_t k = 1;", "for (std::uint8_t k = 0;"),
                 "chain pin 3"),
            "arm_chain writes r.ok (M31)": (mutate(src, attempted, attempted + " r.ok = false;"),
                                            "chain pin 4"),
            "arm_chain writes r.err": (mutate(src, attempted, attempted + " r.err = 5;"),
                                       "chain pin 4"),
            "arm_chain writes r.stage": (mutate(src, attempted, attempted + ' r.stage = "x";'),
                                         "chain pin 4"),
            "a WOW64_32 flag on the node open (M41)":
                (mutate(src, open_node, "RegOpenKeyExW(root, path.c_str(), 0, KEY_NOTIFY |"
                                        " KEY_WOW64_32KEY,"), "chain pin 8"),
            "a WOW64_64 flag on the walk's open (M41)":
                (mutate(src, "RegOpenKeyExW(root, wp.c_str(), 0, KEY_NOTIFY,",
                        "RegOpenKeyExW(root, wp.c_str(), 0, KEY_NOTIFY | KEY_WOW64_64KEY,"),
                 "chain pin 8"),
            "the first ProbeJob site with 15 initialisers (M42)":
                (mutate(src, "chain_traversal_budget(), chain_hook_});",
                        "chain_traversal_budget()});"), "chain pin 9"),
            "the second ProbeJob site with 15 initialisers (M42)":
                (mutate(src, "chain_traversal_budget(), chain_hook_});",
                        "chain_traversal_budget()});", "last"), "chain pin 9"),
            "the third ProbeJob site with 15 initialisers (M42)":
                (mutate(src, "chain_traversal_budget(), chain_hook_},",
                        "chain_traversal_budget()},"), "chain pin 9"),
            "arm_chain forward-declared before its definition":
                (mutate(src, "struct ProbeJob {", "struct ProbeJob {\n    " + CHAIN_HEADER + ";"),
                 "chain pin 1"),
            "a fourth ProbeJob construction site":
                (src + "\nvoid x() { ProbeJob{1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16}; }\n",
                 "chain pin 9"),
            # Pin 11 (A-6c), planted in memory in the real ProbeLaunch site.
            "the ProbeLaunch site with 6 initialisers (the event dropped)":
                (mutate(src, "/*event=*/w.verify_probe && w.chain.snap != 0}", "}"), "chain pin 11"),
            "the ProbeLaunch site with 8 initialisers":
                (mutate(src, "/*event=*/w.verify_probe && w.chain.snap != 0}", "/*event=*/w.verify_probe && w.chain.snap != 0, 0}"),
                 "chain pin 11"),
            "a second ProbeLaunch construction site":
                (src + "\nvoid x() { work.probe_launches.push_back({1,2,3,4,5,6,7}); }\n",
                 "chain pin 11"),
            # Pin 10 (A-5), M35, planted in memory in the real install.
            "the keys retire moved ahead of the repoint branch (M35)":
                (move_before(src, retire_keys, first_branch), "chain pin 10"),
            "the event retire moved ahead of the repoint branch (M35)":
                (move_before(src, retire_event, first_branch), "chain pin 10"),
            "both retire statements moved ahead of the repoint branch (M35)":
                (move_before(move_before(src, retire_event, first_branch), retire_keys,
                             first_branch), "chain pin 10"),
            "the keys retire moved between the repoint and the disarm branch (M35)":
                (move_before(src, retire_keys, "} else if (w.chain_wait) {"), "chain pin 10"),
            "a second keys retire planted ahead of the disarm call (M35)":
                (mutate(src, disarm_call, retire_keys + " " + disarm_call, "last"), "chain pin 10"),
            "a second event retire planted ahead of the repoint call (M35)":
                (mutate(src, repoint_call, retire_event + " " + repoint_call), "chain pin 10"),
            "a third SetThreadpoolWait in the install":
                (mutate(src, disarm_call, disarm_call + " " + disarm_call, "last"), "chain pin 10"),
            "the install forward-declared before its definition":
                (mutate(src, "class WindowsRegistryMechanism final : public ISparkMechanism {",
                        INSTALL_HEADER + ";\nclass WindowsRegistryMechanism final : public ISparkMechanism {"),
                 "chain pin 10"),
            # Pin 12 (g3-safe-1), planted in the real arm.
            "the cut guard removed from the real arm_chain":
                (mutate(src, "if (!registry_chain::prefix_cut_usable(subkey_w, cut)) {", "if (false) {"),
                 "chain pin 12"),
            "the cut guard asked of the next cut in the real arm_chain":
                (mutate(src, "if (!registry_chain::prefix_cut_usable(subkey_w, cut)) {",
                        "if (!registry_chain::prefix_cut_usable(subkey_w, cut + 1)) {"),
                 "chain pin 12"),
            "the cut guard with an extra conjunct in the real arm_chain":
                (mutate(src, "if (!registry_chain::prefix_cut_usable(subkey_w, cut)) {",
                        "if (!registry_chain::prefix_cut_usable(subkey_w, cut) && false) {"),
                 "chain pin 12"),
            "the cut guard extended with a disjunct in the real arm_chain":
                (mutate(src, "if (!registry_chain::prefix_cut_usable(subkey_w, cut)) {",
                        "if (!registry_chain::prefix_cut_usable(subkey_w, cut) || cut == 1) {"),
                 "chain pin 12"),
            "the cut guard that no longer leaves the iteration":
                (mutate(src, "degrade(registry_chain::ChainCause::denied, ERROR_INVALID_NAME);\n"
                             "                    cut_short = true;\n                    break;",
                        "degrade(registry_chain::ChainCause::denied, ERROR_INVALID_NAME);"),
                 "chain pin 12"),
            # Pin 13 (g4-up-1), planted in the real harvest.
            "the root-outcome rule removed from the real harvest install":
                (mutate(src, "registry_chain::root_outcome_admitted(r->held_components, held_is_hive_root(w)) &&\n            ", ""),
                 "chain pin 13"),
            "a trailing disjunction on the real harvest install":
                (mutate(src, "(decided || r->chain_result == registry_chain::ChainResult::Attempted))\n"
                             "            installed = install_chain_locked(",
                        "(decided || r->chain_result == registry_chain::ChainResult::Attempted) ||\n"
                        "            decided)\n            installed = install_chain_locked("),
                 "chain pin 13"),
            "the root-outcome rule made vacuous in the real harvest install":
                (mutate(src, "root_outcome_admitted(r->held_components, held_is_hive_root(w))",
                        "root_outcome_admitted(r->held_components, true)"), "chain pin 13"),
            # Pin 14 (g3-qe-4, M9), planted in the real harvest.
            "the Idle write moved after the real allocating push":
                (mutate(mutate(src, "        w.probe = ProbeState::Idle;\n        w.grace_counted = false; // as after a commit\n", ""),
                        "w.needs_resync = false; // submitted below; restored only if the submit throws",
                        "w.needs_resync = false; w.probe = ProbeState::Idle;"), "chain pin 14"),
            "the settle moved after the real allocating push":
                (mutate(mutate(src, "                    registry_chain::settle_decided(w.chain, Clock::now(), chain_floor());\n", ""),
                        "w.needs_resync = false; // submitted below; restored only if the submit throws",
                        "w.needs_resync = false; registry_chain::settle_decided(w.chain, Clock::now(), chain_floor());"),
                 "chain pin 14"),
            "the resync flag moved after the real allocating push":
                (mutate(mutate(src, "            w.needs_resync = true;\n            w.resync_epoch = ++resync_epoch_;\n        }\n        // (iv)", "        }\n        // (iv)"),
                        "w.needs_resync = false; // submitted below; restored only if the submit throws",
                        "w.needs_resync = false; w.needs_resync = true;"), "chain pin 14"),
        }
        for name, (mutated, pin) in cases.items():
            with self.subTest(mutation=name):
                found = problems(mutated)
                self.assertNotEqual(found, [], f"mutation not caught: {name}")
                self.assertIn(pin, " ".join(found), f"caught by the wrong pin: {name}")

    def test_real_source_consumer_mutations_are_caught(self):
        # Chain pins 6a and 6b (A-6b), M11 and its family, planted in memory in the real file (the
        # file on disk is never touched), each caught by the pin it targets. The unmutated file is
        # shown clean first.
        src = (ROOT / SOURCE).read_text(encoding="utf-8")
        self.assertEqual(problems(src), [], HINT)
        due_call = "const bool chain_staged = chain_due_locked(w, work, now);"
        wake_call = "chain_wake_locked(*w, wake);"
        no_stage = "const bool chain_staged = false;"
        sweep_stamp = "w.last_verify_at = now;\n                    if (!chain_staged) {"
        wake_clause = "wake = std::min(wake, w->last_verify_at + verify_interval);"
        due_def = "bool chain_due_locked(RegWatch& w, SweepWork& work, Clock::time_point now) {"
        wake_def = "void chain_wake_locked(const RegWatch& w, Clock::time_point& wake) const {"
        class_head = "class WindowsRegistryMechanism final : public ISparkMechanism {"
        cases = {
            "the due call moved inside the periodic guard (M11)":
                (mutate(mutate(src, due_call, no_stage), sweep_stamp,
                        "w.last_verify_at = now;\n                    chain_due_locked(w, work, now);\n"
                        "                    if (!chain_staged) {"), "chain pin 6b"),
            "the due call gated by the interval (M11)":
                (mutate(src, due_call, "const bool chain_staged = path_verify_interval().count() > 0 &&"
                                       " chain_due_locked(w, work, now);"), "chain pin 6b"),
            "the due call removed": (mutate(src, due_call, no_stage), "chain pin 6b"),
            "the wake call moved inside the periodic guard (M11)":
                (mutate(mutate(src, wake_call, ""), wake_clause,
                        "{ chain_wake_locked(*w, wake); " + wake_clause + " }"), "chain pin 6b"),
            "the wake call moved after the periodic guard (M11)":
                (mutate(mutate(src, wake_call, ""), wake_clause + "\n                continue;",
                        wake_clause + "\n                chain_wake_locked(*w, wake);\n                continue;"),
                 "chain pin 6b"),
            "the wake call removed": (mutate(src, wake_call, ""), "chain pin 6b"),
            "the due helper reading the interval (6a)":
                (mutate(src, due_def, due_def + " (void)path_verify_interval();"), "chain pin 6a"),
            "the due helper reading path_verify_ms_ (6a)":
                (mutate(src, due_def, due_def + " (void)path_verify_ms_;"), "chain pin 6a"),
            "the due helper consulting chain_enabled (6a)":
                (mutate(src, due_def, due_def + " (void)chain_enabled(w);"), "chain pin 6a"),
            "the wake helper reading the interval (6a)":
                (mutate(src, wake_def, wake_def + " (void)path_verify_interval();"), "chain pin 6a"),
            "the wake helper consulting chain_enabled (6a)":
                (mutate(src, wake_def, wake_def + " (void)chain_enabled(w);"), "chain pin 6a"),
            "the due helper forward-declared before its definition":
                (mutate(src, class_head, "bool chain_due_locked(RegWatch& w, SweepWork& work,"
                                         " Clock::time_point now);\n" + class_head), "chain pin 6a"),
            "the wake helper forward-declared before its definition":
                (mutate(src, class_head, "void chain_wake_locked(const RegWatch& w, Clock::time_point& wake)"
                                         " const;\n" + class_head), "chain pin 6a"),
            "sweep_locked forward-declared before its definition (qe-8)":
                (mutate(src, class_head, "void sweep_locked(SweepWork& work);\n" + class_head), "chain pin 6b"),
            "next_wake_locked forward-declared before its definition (qe-8)":
                (mutate(src, class_head, "Clock::time_point next_wake_locked(Clock::time_point now) const;\n"
                                         + class_head), "chain pin 6b"),
            "a second due call inside the periodic guard beside the compliant first one (qe-8)":
                (mutate(src, sweep_stamp, "w.last_verify_at = now;\n                    chain_due_locked(w, work, now);\n"
                                          "                    if (!chain_staged) {"), "chain pin 6b"),
            "a second wake call after the periodic guard beside the compliant first one (qe-8)":
                (mutate(src, wake_clause + "\n                continue;",
                        wake_clause + "\n                chain_wake_locked(*w, wake);\n                continue;"),
                 "chain pin 6b"),
        }
        for name, (mutated, pin) in cases.items():
            with self.subTest(mutation=name):
                found = problems(mutated)
                self.assertNotEqual(found, [], f"mutation not caught: {name}")
                self.assertIn(pin, " ".join(found), f"caught by the wrong pin: {name}")

    def test_starvation_clear_site_mutations_are_caught(self):
        # Chain pin 15 (g8f-up-2, g8f-qe-2): each clear site deleted, and a clear added where the
        # episode must survive (a sleep until due_at, the Deferred admission backoff), planted in
        # the stand-in and in memory in the real file (the file on disk is never touched).
        call = "clear_chain_starvation_locked(w);"
        for label, src, due_clear, due_clear2, sweep_stub, reconcile_call in (
            ("stand-in", GOOD,
             "if (!w.chain.owed()) {\n            clear_chain_starvation_locked(w);\n            return false;",
             "if (!w.armed || w.chain.snap != 0 || w.probe != ProbeState::Idle) {\n"
             "            clear_chain_starvation_locked(w);\n            return false;",
             "case ProbeState::Deferred:\n                break;",
             "clear_chain_starvation_locked(*w);"),
            ("real source", (ROOT / SOURCE).read_text(encoding="utf-8"),
             "if (!w.chain.owed()) {\n            clear_chain_starvation_locked(w);\n            return false;",
             "if (!w.armed || w.chain.snap != 0 || w.probe != ProbeState::Idle) {\n"
             "            clear_chain_starvation_locked(w);\n            return false;",
             "case ProbeState::Deferred:\n                if (now >= w.next_retry_at) {",
             "clear_chain_starvation_locked(*w);"),
        ):
            self.assertEqual(problems(src), [], HINT)
            sweep_clear = "if (w.probe != ProbeState::Idle)\n                clear_chain_starvation_locked(w);\n            switch (w.probe) {"
            cases = {
                "the clear removed from the not-owed return":
                    mutate(src, due_clear, due_clear.replace(call, "")),
                "the clear removed from the not-eligible return":
                    mutate(src, due_clear2, due_clear2.replace(call, "")),
                "a clear added to the sleep until due_at":
                    mutate(src, "if (now < w.chain.due_at)\n            return false;" if label == "stand-in"
                           else "if (now < w.chain.due_at)\n            return false;",
                           "if (now < w.chain.due_at) {\n            clear_chain_starvation_locked(w);\n"
                           "            return false;\n        }"),
                "the sweep's clear removed":
                    mutate(src, sweep_clear, "switch (w.probe) {"),
                "the sweep's clear moved into the Deferred arm":
                    mutate(mutate(src, sweep_clear, "switch (w.probe) {"), sweep_stub,
                           sweep_stub.replace(":\n", ":\n                clear_chain_starvation_locked(w);\n", 1)),
                "the sweep's clear restricted to a Pending watch":
                    mutate(src, sweep_clear, sweep_clear.replace("w.probe != ProbeState::Idle",
                                                                 "w.probe == ProbeState::Pending")),
                "the launch's clear removed":
                    mutate(src, reconcile_call, ""),
                "a clear on another path":
                    mutate(src, "void chain_wake_locked(const RegWatch& w, Clock::time_point& wake) const {",
                           "void chain_wake_locked(const RegWatch& w, Clock::time_point& wake) const {"
                           " clear_chain_starvation_locked(const_cast<RegWatch&>(w));"),
                "the clear helper renamed away":
                    mutate(src, "static void clear_chain_starvation_locked(RegWatch& w) noexcept {",
                           "static void end_starvation_locked(RegWatch& w) noexcept {"),
            }
            for name, mutated in cases.items():
                with self.subTest(source=label, mutation=name):
                    found = problems(mutated)
                    self.assertNotEqual(found, [], f"mutation not caught: {name}")
                    self.assertIn("chain pin 15", " ".join(found), f"caught by the wrong pin: {name}")

    def test_arm_mutations_are_caught(self):
        # Pin 16 (#9604), in the stand-in and in the real file.
        real = (ROOT / SOURCE).read_text(encoding="utf-8")
        for label, src in (("stand-in", GOOD), ("real", real)):
            guard = VERIFY_GUARD
            refusal = COMMIT_REFUSAL
            extra = "::RegNotifyChangeKeyValue(r.key.get(), FALSE, 1, r.event.get(), TRUE);"
            cases = {
                "the probe event created for a verification too":
                    mutate(src, guard, "if (true) {"),
                "the target notify not gated on a verification":
                    mutate(src, guard, "if (true) {", which=1),
                "a notify added in the job's call operator":
                    mutate(src, "probe_once(r);", "probe_once(r); " + extra),
                "a notify added in a helper":
                    mutate(src, "stage_ancestor_rearm_locked(w);",
                           extra + " stage_ancestor_rearm_locked(w);", which="last"),
                "the ancestor notify not gated on a verification":
                    mutate(src, guard, "if (true) {", which="last"),
                "an armed write outside the guarded block":
                    mutate(src, guard, "r.armed = true;\n            " + guard),
                "a result marked armed outside probe_once":
                    mutate(src, refusal, "res.armed = true;\n        " + refusal),
                "commit_locked's refusal removed":
                    mutate(src, refusal, "if (false) {"),
                "the key installed before the refusal":
                    mutate(src, refusal, "w.open_key = std::move(res.key);\n        " + refusal),
                "a second target install":
                    mutate(src, "stage_ancestor_rearm_locked(w);",
                           "w.event = std::move(r->event); stage_ancestor_rearm_locked(w);",
                           which="last"),
                "the Ancestor verdict commits its own result":
                    mutate(src, "stage_ancestor_rearm_locked(w);",
                           "commit_locked(w, std::move(*r), work);", which="last"),
                "a converted verification no longer leaves before the commit":
                    mutate(src, CONVERTED, "if (was_verification && false) {"),
                "a new watch launched as a verification":
                    mutate(src, "/*is_verification=*/false", "/*is_verification=*/true"),
                "the first re-arm site ignores the verification flag":
                    mutate(src, "/*is_verification=*/w.verify_probe,",
                           "/*is_verification=*/false,"),
                "the last re-arm site ignores the verification flag":
                    mutate(src, "/*is_verification=*/w.verify_probe,",
                           "/*is_verification=*/false,", which="last"),
                "the flag reassigned after the job is built":
                    mutate(src, "stage_ancestor_rearm_locked(w);",
                           "job.is_verification = false; stage_ancestor_rearm_locked(w);",
                           which="last"),
            }
            for name, mutated in cases.items():
                with self.subTest(source=label, mutation=name):
                    found = problems(mutated)
                    self.assertNotEqual(found, [], f"mutation not caught: {name}")
                    self.assertIn("chain pin 16", " ".join(found), f"caught by the wrong pin: {name}")

    def test_literals_and_comments_do_not_count(self):
        noisy = GOOD + '\nconst char* s = "RegCloseKey( RegOpenKeyExW(root, nullptr";\n// RegCloseKey(\n'
        self.assertEqual(problems(noisy), [])

    def test_digit_separators_do_not_blank_code(self):
        # A C++14 digit separator is a lone apostrophe; it must not start a "literal" that swallows
        # the code up to the next apostrophe (here the walk's open and the guard would vanish).
        sep = "constexpr int kBase = 30'000;\n"
        src = sep + mutate(GOOD, "RegOpenKeyExW(root, wp.c_str()", "RegOpenKeyExW(root, nullptr")
        src += "\nconstexpr char kC = 'x'; constexpr int kCap = 300'000;\n"
        self.assertNotEqual(problems(src), [], "a digit separator hid a null-subkey open")
        self.assertEqual(problems(sep + GOOD + "constexpr int kCap = 300'000;\n"), [])


if __name__ == "__main__":
    unittest.main()
