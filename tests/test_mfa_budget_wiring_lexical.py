#!/usr/bin/env python3
"""BEST-EFFORT lexical tripwire (WP03): every production verifier of a second-factor code is
budgeted, per handler.

`AuthDB::mfa_verify_login_code` / `mfa_consume_recovery_code` are the two guessable checks. Outside
auth_db.* they may be called ONLY from server/core/src/auth_routes.cpp. Inside it, each of the two
budgeted handlers (`/login/mfa`, `/login/mfa/stepup`; the enroll handler between them is
deliberately not budgeted and must call neither) must, in this order and inside its own body:
  1. take the PBKDF2 slot (`acquire_pbkdf2(`) for recovery-shaped codes,
  2. `mfa_budget_reserve(`,
  3. only then call a verifier (exactly two verifier calls per handler),
  4. settle the reservation (`mfa_budget_note_failure(` and `mfa_budget_refund(`).
It also pins the PASSWORD side (#8215, `verify_password_with_lockout`): sso-only gate, PBKDF2 slots,
then the database reservation BEFORE `verify_password(` (fail closed on a reserve error, no hash for
a locked account), the refund shape, `auth.lockout.applied` only after a failed verify, and no
per-process stripe. And it pins the break-glass arm state at `/login/mfa` and the tri-state gate (WP03):
  a. the pending token records `break_glass`; exactly two gate calls, each first in its own
     `if (entry.break_glass) {`;
  b. re-check #1 precedes the reservation and every verifier, records `arm1` from an armed
     answer, and both of its refusals return;
  c. re-check #2 samples ONE clock value on the statement after its gate call, admits only with
     `arm1` set and (armed, or the bounded transient rule with all four clauses), returns on a
     refusal, and nothing but the MintDenial declaration sits between it and the mint;
  d. the gate result has no comparison operator and no conversion, nothing spells
     `!= SsoOnlyLocalGate::kRefused`, and the password-change gate uses the one admit set;
  e. the gate applies the 4.5 s cap on both of its armed return paths and writes the
     last-not-armed time in one place only.
The script also runs a SELFTEST that deletes each of those anchors from an in-memory copy and
requires the check to fail, so a tripwire that stops tripping is itself a failure. Not proof: the
unit tests drive the behaviour.
"""
import itertools
import pathlib
import re
import sys

SRC = pathlib.Path(__file__).resolve().parent.parent / "server" / "core" / "src"
CALL = re.compile(r"(?:->|\.)\s*(mfa_verify_login_code|mfa_consume_recovery_code)\s*\(")


def strip_comments(t):
    t = re.sub(r"/\*.*?\*/", "", t, flags=re.S)
    return re.sub(r"//[^\n]*", "", t)


def handler(t, start_pat, end_pat):
    a = t.find(start_pat)
    b = t.find(end_pat, a + 1) if a >= 0 else -1
    return (a, b) if a >= 0 and b > a else None


def check_routes(t):
    """t = comment-stripped auth_routes.cpp. Returns a list of problems."""
    bad = []
    spans = {
        "/login/mfa": handler(t, 'sink.Post("/login/mfa",', 'sink.Post("/login/mfa/enroll"'),
        "/login/mfa/enroll": handler(t, 'sink.Post("/login/mfa/enroll"', 'sink.Post("/login/mfa/stepup"'),
        "/login/mfa/stepup": handler(t, 'sink.Post("/login/mfa/stepup"', 'sink.Post("/logout"'),
    }
    for name, sp in spans.items():
        if sp is None:
            bad.append(f"handler {name} not found")
    if bad:
        return bad
    a, b = spans["/login/mfa/enroll"]
    if CALL.search(t[a:b]):
        bad.append("the unbudgeted enroll handler calls a code verifier")
    for name in ("/login/mfa", "/login/mfa/stepup"):
        a, b = spans[name]
        body = t[a:b]
        calls = [m.start() for m in CALL.finditer(body)]
        if len(calls) != 2:
            bad.append(f"{name}: expected 2 verifier calls, found {len(calls)}")
            continue
        acq = body.find("acquire_pbkdf2(")
        res = body.find("mfa_budget_reserve(")
        if res < 0:
            bad.append(f"{name}: no mfa_budget_reserve(")
        elif res > calls[0]:
            bad.append(f"{name}: mfa_budget_reserve( is after the first verifier call")
        if acq < 0:
            bad.append(f"{name}: no acquire_pbkdf2(")
        elif res >= 0 and acq > res:
            bad.append(f"{name}: acquire_pbkdf2( must precede mfa_budget_reserve(")
        for tok in ("mfa_budget_note_failure(", "mfa_budget_refund("):
            if tok not in body:
                bad.append(f"{name}: {tok} missing")
    return bad


def check_gate_order(t, hpp="", server=""):
    """verify_password_with_lockout shape (token/regex level, see LIMITS), #8215: the sso-only gate
    FIRST; the break-glass slot (every attempt, no over-length shortcut) and the ordinary slot
    BEFORE the reservation; the reservation (`reserve_password_attempt(`) only when lockout_active
    and BEFORE `verify_password(`; a failed reservation returns kStoreUnavailable (fail CLOSED) and
    an unreserved (locked) one returns kLocked, both before any hash; the refund subtracts the
    count the reserve returned and `auth.lockout.cleared` needs a count above 1; the lock evidence
    (`auth.lockout.applied`) is emitted only after the verify, never at reserve time; and no
    per-process lock, stripe or waiter survives."""
    a = t.find("AuthRoutes::verify_password_with_lockout(")
    if a < 0:
        return ["verify_password_with_lockout not found"]
    body = t[a:]
    fn_end = body.find("void AuthRoutes::count_budget_refusal")
    fn = body if fn_end < 0 else body[:fn_end]
    gate = fn.find("opts.pre_verify_gate()")
    bg_slot = fn.find("acquire_pbkdf2(Pbkdf2Class::kBreakGlass")
    m = re.search(r"acquire_pbkdf2\(\s*!login_route", fn)
    slot = m.start() if m else -1
    reserve = fn.find("db->reserve_password_attempt(")
    verify = fn.find("auth_mgr_.verify_password(")
    refund_def = fn.find("db->refund_password_attempt(")
    anchors = {"pre_verify_gate": gate, "break-glass slot": bg_slot, "ordinary slot": slot,
               "reserve_password_attempt(": reserve, "verify_password(": verify,
               "refund_password_attempt(": refund_def}
    missing = [k for k, v in anchors.items() if v < 0]
    if missing:
        return [f"anchors missing: {missing}"]
    bad = []
    if not gate < bg_slot or not gate < slot:
        bad.append("the sso-only pre_verify_gate must run BEFORE every slot (its arm-state read is "
                   "cached and single-flight, so this position cannot park workers)")
    if not bg_slot < reserve or not slot < reserve:
        bad.append("both PBKDF2 slots must be taken BEFORE the reservation (a full budget answers "
                   "the same 429 for a locked and an unlocked account)")
    if not reserve < verify:
        bad.append("the attempt must be RESERVED before verify_password( (reserve-before-verify)")
    if not re.search(r"if \(break_glass_attempt\) \{\s*pbkdf2_slot\.emplace\(acquire_pbkdf2\(Pbkdf2Class::kBreakGlass", fn):
        bad.append("the break-glass slot must be taken for EVERY break-glass attempt "
                   "(`if (break_glass_attempt) {`, no over-length shortcut)")
    if not re.search(r"\} else \{\s*pbkdf2_slot\.emplace\(acquire_pbkdf2\(\s*!login_route", fn):
        bad.append("the ordinary slot must be taken for EVERY other attempt "
                   "(`} else {`, no over-length shortcut)")
    if re.search(r"password_exceeds_max\(password\)\)?\s*\{\s*(?:const bool login_route|pbkdf2_slot)", fn):
        bad.append("a slot must not be skipped for an over-length password")
    if not re.search(r"if \(!pbkdf2_slot->ok\(\)\)\s*return \{PasswordCheckOutcome::kBusy", fn):
        bad.append("a refused slot must answer kBusy before the reservation")
    if "if (lockout_active && auth_mgr_.auth_db_ptr()) {" not in fn[:reserve][-800:]:
        bad.append("the reservation must be taken only when lockout_active (the break-glass "
                   "account and threshold 0 keep no counter)")
    no_rsv = fn.find("if (!rsv) {")
    not_reserved = fn.find("if (!rsv->reserved) {")
    stor = fn.find("PasswordCheckOutcome::kStoreUnavailable", no_rsv if no_rsv >= 0 else 0)
    locked = fn.find("PasswordCheckOutcome::kLocked", not_reserved if not_reserved >= 0 else 0)
    if no_rsv < 0 or not_reserved < 0 or not (reserve < no_rsv < stor < not_reserved < locked < verify):
        bad.append("a failed reservation must return kStoreUnavailable (fail CLOSED) and a locked one "
                   "kLocked, in that order, BEFORE verify_password(")
    for tok in ("login_lock_for", "stripe", "Stripe", "timed_mutex", "try_lock_for", "lock_guard",
                "scoped_lock", "unique_lock", "record_failed_login(", "lockout_status(",
                "clear_failed_logins("):
        if tok in fn:
            bad.append(f"no per-process lock and no pre-reservation recorder may return: {tok}")
    applied = fn.find('"auth.lockout.applied"')
    if applied < 0 or applied < verify:
        bad.append("auth.lockout.applied must be emitted only AFTER verify_password( failed, never "
                   "at reserve time")
    if not re.search(r'if \(armed_source\)\s*emit_lock_applied\("source", cfg_\.auth_lockout_threshold, ""\);'
                     r'\s*if \(armed_account\)\s*emit_lock_applied\("account", '
                     r'cfg_\.auth_lockout_account_threshold, ""\);', fn[verify:]):
        bad.append("auth.lockout.applied must be gated on the reservation that armed each lock")
    if ('const char* note = r ? " lock stands" : " refund failed, lock stands";' not in fn or
            not re.search(r'if \(armed_source && \(!r \|\| r->source_locked\)\)\s*emit_lock_applied\("source"', fn) or
            not re.search(r'if \(armed_account && \(!r \|\| r->account_locked\)\)\s*emit_lock_applied\("account"', fn)):
        bad.append("an ARMING attempt whose lock stands after a non-failed verify (or whose refund "
                   "failed) must still write the applied evidence, per tier")
    guard = fn.find("ReservationGuard")
    if guard < 0 or not (reserve < guard < verify):
        bad.append("the ReservationGuard (the single release point on an unwinding exit) must be "
                   "declared after the reservation and before verify_password(")
    if "reservation_guard{refund, reserved_count > 0}" not in fn:
        bad.append("the guard must be armed exactly when a reservation was taken")
    if fn.count("reservation_guard.resolve()") < 3:
        bad.append("every verdict branch (transient, bad credential, success) must resolve the guard")
    bc = fn.find("if (!verified) {")
    if bc < 0 or fn[bc:].find("reservation_guard.resolve()") < 0 or \
            fn[bc:].find("reservation_guard.resolve()") > fn[bc:].find("opts.on_bad_credential"):
        bad.append("a verified wrong password must resolve the guard BEFORE the failure evidence "
                   "runs (the strike stands even if that evidence throws)")
    if guard >= 0 and "catch (...)" not in fn[guard:guard + 900]:
        bad.append("the guard's destructor must swallow every exception (noexcept release)")
    if not re.search(r"reservation_guard\.resolve\(\);\s*const auto refunded = refund\(reserved_count, true\);\s*(?://[^\n]*\s*)*emit_standing_locks\(refunded\);", fn):
        bad.append("a verified password must resolve the guard BEFORE its refund and refund the "
                   "count the reserve returned, with the one bounded retry (refund(reserved_count, true))")
    if "reserved_count > 1" not in fn:
        bad.append("auth.lockout.cleared must need a returned count above 1")
    if not re.search(r"reservation_guard\.resolve\(\);\s*const auto transient_refund = refund\(1, false\);\s*(?://[^\n]*\s*)*emit_standing_locks\(transient_refund\);", fn):
        bad.append("a transient verify failure must resolve the guard BEFORE refunding exactly 1, "
                   "without a retry")
    if "release(1, false)" not in fn:
        bad.append("the guard's unwinding refund must be exactly 1 with no retry")
    if hpp:
        for tok in ("kLoginStripeWait", "kStripeWaitersPerStripe", "stripe_waiter", "login_locks_"):
            if tok in hpp:
                bad.append(f"auth_routes.hpp must no longer declare {tok}")
    if server:
        # Line-anchored statements: a commented-out call, a token inside a string literal and an
        # altered argument all fail these (the sizing helper is the single source, unit-tested).
        for pat, what in (
            (r"(?m)^\s*const auto sz = yuzu::server::login_sizing\(pool_max, cfg_\.auth_pbkdf2_per_source_cap\);",
             "const auto sz = login_sizing(pool_max, cfg_.auth_pbkdf2_per_source_cap)"),
            (r"(?m)^\s*auth_routes_->set_pbkdf2_cap\(sz\.cap\);", "auth_routes_->set_pbkdf2_cap(sz.cap)"),
            (r"(?m)^\s*auth_routes_->pbkdf2_budget\(\)\.set_per_source_cap\(cfg_\.auth_pbkdf2_per_source_cap\);",
             "set_per_source_cap(cfg_.auth_pbkdf2_per_source_cap)"),
        ):
            if not re.search(pat, server):
                bad.append(f"server.cpp must contain the statement {what} (production sizing)")
        if "stripe" in server.lower():
            bad.append("server.cpp must no longer mention the login stripe (series, gauges, log lines)")
    return bad


SOURCE_WRITE = re.compile(r"(?:INSERT\s+INTO|UPDATE|DELETE\s+FROM|TRUNCATE(?:\s+TABLE)?)\s+"
                          r"auth\.login_source_attempts")


def check_source_writes(files):
    """#10879: every write to auth.login_source_attempts is made under the account's row lock. The
    SQL lives in ONE header so that rule has one place to hold (the behaviour is pinned by the
    held-row-lock test in test_auth_lockout.cpp)."""
    return [f"{name} writes auth.login_source_attempts: that SQL belongs in auth_db_sql_helpers.hpp"
            for name, t in files.items()
            if isinstance(t, str) and name != "auth_db_sql_helpers.hpp" and SOURCE_WRITE.search(re.sub(r'"\s*"', "", t))]


GATE1 = "const SsoOnlyGateResult gate1 = sso_only_local_password_gate(entry.username);"
GATE2 = ("const SsoOnlyGateResult gate2 =\n                "
         "sso_only_local_password_gate(entry.username, SsoOnlyArmRead::kOwnFreshRead);")
ADMIT_SET = "return state == SsoOnlyLocalGate::kOpen || state == SsoOnlyLocalGate::kBreakGlassArmed;"


def _ws(t):
    return re.sub(r"\s+", " ", t).strip()


def _block_end(t, open_idx):
    """Index just past the brace block that opens at t[open_idx] == '{' (no string awareness;
    the pinned blocks hold no brace inside a literal)."""
    depth = 0
    for i in range(open_idx, len(t)):
        if t[i] == "{":
            depth += 1
        elif t[i] == "}":
            depth -= 1
            if depth == 0:
                return i + 1
    return -1


FOR_TEST_DECL = re.compile(r"\b(\w+_for_test)\s*\(")
PRODUCTION_TREES = ("server", "agents", "common", "sdk", "enterprise")


_PROD_CACHE = {}
_SEAM_SCAN_CACHE = {}


def load_production_sources():
    """Every C++ source and header outside tests/ that mentions `_for_test` (comment-stripped),
    keyed by repo-relative path. Read once per run."""
    if "files" in _PROD_CACHE:
        return _PROD_CACHE["files"]
    root = SRC.parent.parent.parent
    out = {}
    for tree in PRODUCTION_TREES:
        base = root / tree
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*")):
            if p.suffix not in (".cpp", ".hpp", ".h", ".cc", ".mm") or not p.is_file():
                continue
            rel = p.relative_to(root).as_posix()
            if "/tests/" in "/" + rel or "vcpkg_installed" in rel or p.name == "server.cpp":
                continue
            raw = p.read_text(encoding="utf-8", errors="replace")
            if "_for_test" in raw:
                out[rel] = strip_comments(raw)
    # server.cpp is read raw (see load()); a *_for_test( call in it is a call either way.
    sp = root / "server" / "core" / "src" / "server.cpp"
    if sp.is_file():
        out["server/core/src/server.cpp"] = sp.read_text(encoding="utf-8", errors="replace")
    _PROD_CACHE["files"] = out
    return out


def check_for_test_callers(files):
    """No file outside tests/ calls a *_for_test member of AuthRoutes. The names are read from
    auth_routes.hpp; auth_routes.hpp declares them and auth_routes.cpp may DEFINE them
    (`AuthRoutes::name(`), nothing else may spell `name(`."""
    hpp = files.get("auth_routes.hpp", "")
    names = sorted(set(FOR_TEST_DECL.findall(hpp)))
    if not names:
        return ["no *_for_test member found in auth_routes.hpp (the pin has nothing to check)"]
    prod = files.get("__production__")
    key = None
    if prod is None:
        key = tuple(names)
        if key in _SEAM_SCAN_CACHE:  # the real tree does not change between selftest mutants
            return list(_SEAM_SCAN_CACHE[key])
        prod = load_production_sources()
    bad = []
    for rel, text in prod.items():
        if rel.endswith("server/core/src/auth_routes.hpp"):
            continue
        for n in names:
            for m in re.finditer(r"\b" + re.escape(n) + r"\s*\(", text):
                if rel.endswith("server/core/src/auth_routes.cpp") and \
                        text[max(0, m.start() - 12):m.start()].endswith("AuthRoutes::"):
                    continue  # the out-of-line definition
                bad.append(f"{rel}: calls AuthRoutes test seam {n}( outside tests/")
    if key is not None:
        _SEAM_SCAN_CACHE[key] = list(bad)
    return bad


def check_arm_recheck(files):
    """WP03: the break-glass arm state at the MFA step and the tri-state gate (see the module
    docstring's second list). Token level, like the rest of this file."""
    bad = []
    t = files.get("auth_routes.cpp", "")
    hpp = files.get("auth_routes.hpp", "")
    sp = handler(t, 'sink.Post("/login/mfa",', 'sink.Post("/login/mfa/enroll"')
    if sp is None:
        return ["handler /login/mfa not found (arm re-check)"]
    body = t[sp[0]:sp[1]]
    # The pending token records that the password step was the armed break-glass account's.
    if not re.search(r"entry\.break_glass = break_glass_login;", t):
        bad.append("the pending token must record break_glass (entry.break_glass = break_glass_login;)")
    # Exactly two gate calls, each inside `if (entry.break_glass) {`.
    if body.count("sso_only_local_password_gate(") != 2:
        bad.append(f"/login/mfa: expected 2 arm-gate calls, found {body.count('sso_only_local_password_gate(')}")
    for g in (GATE1, GATE2):
        if not re.search(r"if \(entry\.break_glass\) \{\s*" + re.escape(g), body):
            bad.append(f"/login/mfa: `{g}` must be the first statement of `if (entry.break_glass) {{`")
    g1, g2 = body.find(GATE1), body.find(GATE2)
    res = body.find("mfa_budget_reserve(")
    calls = [m.start() for m in CALL.finditer(body)]
    mint = body.find("create_local_session(")
    if min(g1, g2, res, mint) < 0 or not calls:
        return bad + ["/login/mfa: arm re-check anchors missing"]
    # Re-check #1 is before the reservation and before any verifier, and both of its refusals return.
    if not g1 < res or not g1 < calls[0]:
        bad.append("/login/mfa: the first arm re-check must precede mfa_budget_reserve( and the first verifier")
    if g1 < res and body[g1:res].count("return;") != 2:
        bad.append("/login/mfa: the first arm re-check must have exactly two refusals, each ending in return;")
    if "arm1 = ArmSnapshot{gate1.arm_id, gate1.deadline, gate1.read_at, gate1.read_wall_at};" not in body[g1:res]:
        bad.append("/login/mfa: the first arm re-check must record arm1 from the armed answer, with the wall "
                   "time at which THAT read started (gate1.read_wall_at), not a sample taken after the gate returned")
    for stmt in ("const bool superseded1 = gate1.state == SsoOnlyLocalGate::kBreakGlassArmed && "
                 "gate1.last_not_armed_at && *gate1.last_not_armed_at >= gate1.read_at;",
                 "if (gate1.state == SsoOnlyLocalGate::kBreakGlassArmed && !superseded1) {"):
        if stmt not in _ws(body[g1:res]):
            bad.append(f"/login/mfa: the first arm re-check must contain `{stmt}` (an armed answer older "
                       "than a not-armed read this server holds is refused before anything is spent)")
    if "arm_wall_clock_now()" in body[g1:res]:
        bad.append("/login/mfa: no wall-clock sample between the first gate call and the reservation "
                   "(the anchor is the read's start, carried by the gate)")
    # Re-check #2: the gate, then ONE clock sample, then the decision, then the mint.
    if not calls[-1] < g2 < mint:
        bad.append("/login/mfa: the second arm re-check must be after the verifiers and before the mint")
    seg = body[g2:mint] if g2 < mint else ""
    if not re.search(re.escape(GATE2) + r"\s*const auto now2 = arm_clock_now\(\);", body):
        bad.append("/login/mfa: now2 must be sampled on the statement after the second gate call")
    if seg.count("arm_clock_now()") != 1:
        bad.append("/login/mfa: exactly one clock sample between the second gate call and the mint")
    # The wall clock (suspend detection) is sampled once, right after now2, and appears only in the
    # refusing clause: wall time is never evidence for admitting.
    if not re.search(r"const auto now2 = arm_clock_now\(\);\s*const auto wall2 = arm_wall_clock_now\(\);", seg):
        bad.append("/login/mfa: wall2 must be sampled on the statement after now2")
    if seg.count("arm_wall_clock_now()") != 1 or seg.count("wall2") != 2:
        bad.append("/login/mfa: exactly one wall-clock sample, used only in the transient admit rule")
    for clause in ("gate2.state == SsoOnlyLocalGate::kTransient",
                   "!arm1->arm_id.empty()",
                   "now2 < arm1->deadline",
                   "arm_observation_fresh(arm1->read_at, now2)",
                   "wall2 - arm1->wall_at <= kArmSnapshotMaxAge",
                   "gate2.arm_id == arm1->arm_id",
                   "!(gate2.last_not_armed_at && *gate2.last_not_armed_at >= arm1->read_at)"):
        if clause not in seg:
            bad.append(f"/login/mfa: the transient admit rule must contain `{clause}`")
    # C-01 (PR #8626 review): an ARMED own read is also tested for supersession, against the own
    # read's own start: a not-armed read recorded at or after it started refuses.
    if not re.search(r"const bool armed_ok =\s*gate2\.state == SsoOnlyLocalGate::kBreakGlassArmed &&\s*"
                     r"!\(gate2\.last_not_armed_at && \*gate2\.last_not_armed_at >= gate2\.read_at\);", seg):
        bad.append("/login/mfa: armed_ok must be `armed && !(gate2.last_not_armed_at && "
                   "*gate2.last_not_armed_at >= gate2.read_at)` (an armed own read is superseded "
                   "by a not-armed read that ended at or after it started)")
    if not re.search(r"const bool admit =\s*arm1\.has_value\(\) &&\s*"
                     r"\(armed_ok \|\| transient_ok\);", seg):
        bad.append("/login/mfa: admit must be `arm1.has_value() && (armed_ok || transient_ok)` "
                   "(a login with no first-re-check snapshot never mints)")
    refuse = seg.find("if (!admit) {")
    if refuse < 0:
        bad.append("/login/mfa: `if (!admit) {` missing")
    else:
        end = _block_end(seg, refuse + len("if (!admit) "))
        blk = seg[refuse:end] if end > 0 else ""
        if "return;" not in blk:
            bad.append("/login/mfa: the second arm re-check's refusal must return")
        tail = _ws(seg[end:]) if end > 0 else ""
        want = ("admitted_under_transient = gate2.state == SsoOnlyLocalGate::kTransient; } "
                "auth::AuthManager::MintDenial denial = auth::AuthManager::MintDenial::kNone; "
                "auto token = auth_mgr_.")
        if tail != want:
            bad.append("/login/mfa: nothing but the transient marker and the MintDenial declaration "
                       "may sit between the second arm re-check and the mint")
    if 'counter("yuzu_auth_break_glass_pending_refused_total")' in t:
        bad.append("yuzu_auth_break_glass_pending_refused_total must carry reason and stage labels")
    # SG-1 (governance on the C-01 fix): the "not armed" time only moves forward. Every write is
    # guarded by `if (!x || *x < v) x = v;`; an own read records its END (`finished`), the shared
    # refresh its START (`started`, governance UP-1: recording the end there refuses re-armed
    # logins after the recovery code is spent).
    nat = "bg_last_not_armed_at_"
    writes = re.findall(re.escape(nat) + r"\s*=\s*(\w+)\s*;", t)
    guarded = re.findall(r"if \(!" + re.escape(nat) + r" \|\| \*" + re.escape(nat) +
                         r" < (\w+)\)\s*" + re.escape(nat) + r" = (\w+);", t)
    if sorted(writes) != ["finished", "started"]:
        bad.append(f"{nat}: expected exactly two writes, the own read's `finished` and the shared "
                   f"refresh's `started`; found {sorted(writes)}")
    if sorted(g for g, v in guarded if g == v) != sorted(writes):
        bad.append(f"{nat}: every write must be monotonic, `if (!{nat} || *{nat} < v) {nat} = v;` "
                   "(a slow shared read must not lower a newer time an own read recorded)")
    # The gate result cannot be compared with, or converted to, the bare state.
    for name, text in files.items():
        if name.startswith("__"):
            continue
        if "!= SsoOnlyLocalGate::kRefused" in text:
            bad.append(f"{name}: `!= SsoOnlyLocalGate::kRefused` admits kTransient; name the admitted states")
    if re.search(r"operator\s*[!=]=\s*\([^)]*SsoOnlyGateResult", hpp) or \
            re.search(r"operator\s+SsoOnlyLocalGate\b", hpp):
        bad.append("SsoOnlyGateResult must have no comparison operator and no conversion")
    for term in ("!SsoGateEqComparable<SsoOnlyGateResult, SsoOnlyLocalGate>",
                 "!SsoGateNeComparable<SsoOnlyGateResult, SsoOnlyLocalGate>",
                 "!std::is_convertible_v<SsoOnlyGateResult, SsoOnlyLocalGate>"):
        if term not in hpp:
            bad.append(f"auth_routes.hpp: the static_assert term `{term}` is missing")
    if ADMIT_SET not in hpp:
        bad.append("admits_password_evaluation() must admit exactly kOpen and kBreakGlassArmed")
    a = t.find("PasswordVerifyFn AuthRoutes::password_change_verify_fn()")
    b = t.find("SsoOnlyGateResult AuthRoutes::sso_only_local_password_gate(")
    if a < 0 or b < a:
        bad.append("password_change_verify_fn / the gate definition not found")
    else:
        if "return sso_only_local_password_gate(username).admits_password_evaluation();" not in t[a:b]:
            bad.append("the password-change gate must be `...admits_password_evaluation()`")
        gate_end = t.find("void AuthRoutes::register_routes(", b)
        gate = t[b:gate_end]
        for stmt in ("if (!arm_observation_fresh(bg_arm_started_, now)) {",
                     "if (armed_now && !arm_observation_fresh(started, finished)) {"):
            if stmt not in gate:
                bad.append(f"the gate must apply the cap as `{stmt}`")
        # The wall anchor of a cached snapshot is the wall time when its read STARTED (UP-1b).
        if "const auto started_wall = arm_wall_clock_now();" not in gate or \
                gate.find("const auto started_wall = arm_wall_clock_now();") > gate.find("read = hook(username);"):
            bad.append("the gate must sample `started_wall` before the read")
        for stmt in ("bg_arm_started_wall_ = started_wall;", "out.read_wall_at = bg_arm_started_wall_;",
                     "out.read_wall_at = started_wall;"):
            if stmt not in gate:
                bad.append(f"the gate must contain `{stmt}`")
        # An armed snapshot older than a not-armed read this server holds is never served (UP-2).
        for stmt in ("const bool superseded = bg_arm_armed_ && bg_last_not_armed_at_ && "
                     "*bg_last_not_armed_at_ >= bg_arm_started_;",
                     "if (bg_arm_valid_ && now - bg_arm_at_ < kBreakGlassArmCacheTtl && !superseded) {"):
            if stmt not in _ws(gate):
                bad.append(f"the gate must contain `{stmt}`")
        if "const auto started = arm_clock_now();" not in gate or \
                gate.find("const auto started = arm_clock_now();") > gate.find("read = hook(username);"):
            bad.append("the gate must sample `started` before the read")
        # #8632 Step A: every sso-only name goes through the shared refresh BEFORE the
        # name test, and the refresh queries the CONFIGURED break-glass user, never the submitted name.
        wsg = _ws(gate)
        shared_call = wsg.find("SsoOnlyGateResult shared = break_glass_arm_shared_gate();")
        name_test = wsg.find("if (username != cfg_.break_glass_user) return out; return shared;")
        if shared_call < 0 or name_test < shared_call:
            bad.append("the gate must call break_glass_arm_shared_gate() for EVERY name BEFORE the "
                       "`username != cfg_.break_glass_user` return (#8632 Step A)")
        if "SsoOnlyGateResult AuthRoutes::break_glass_arm_shared_gate() { SsoOnlyGateResult out; " \
                "const std::string& username = cfg_.break_glass_user;" not in wsg:
            bad.append("break_glass_arm_shared_gate() must bind `username` to cfg_.break_glass_user "
                       "(the refresh query is never the submitted name)")
        busy = re.search(r"compare_exchange_strong\(expected, true\)\) \{(.*?)count\(\"refresh_busy\"\);", gate, re.S)
        if not busy or "out.arm_id = bg_last_armed_id_;" not in busy.group(1) or \
                "out.last_not_armed_at = bg_last_not_armed_at_;" not in busy.group(1) or \
                "std::lock_guard lk(bg_arm_mu_);" not in busy.group(1):
            bad.append("a refresh_busy answer must re-read the last armed id and the last-not-armed "
                       "time under the mutex after the failed CAS")
        if gate.count("bg_last_not_armed_at_ =") != 1:
            bad.append("the gate must write bg_last_not_armed_at_ in exactly one place (a not-armed read)")
        own_a = t.find("SsoOnlyGateResult AuthRoutes::break_glass_arm_own_read(")
        own = t[own_a:b] if 0 <= own_a < b else ""
        if not own:
            bad.append("break_glass_arm_own_read must be defined before the gate")
        else:
            if own.count("bg_last_not_armed_at_ =") != 1:
                bad.append("the own read must write bg_last_not_armed_at_ in exactly one place "
                           "(a successful not-armed read)")
            for forbidden in ("bg_arm_armed_ =", "bg_arm_at_ =", "bg_arm_deadline_ =", "bg_arm_started_ =",
                              "bg_arm_id_ =", "bg_arm_started_wall_ =", "bg_arm_valid_ = true",
                              "compare_exchange_strong"):
                if forbidden in own:
                    bad.append(f"the second re-check's own read must not write the armed cache or "
                               f"take the single flight (`{forbidden}`)")
            for needed in ("const bool too_old = armed_now && !arm_observation_fresh(started, finished);",
                           "if (read.ok && !armed_now) {",
                           "if (!bg_last_not_armed_at_ || *bg_last_not_armed_at_ < finished)"):
                if needed not in own:
                    bad.append(f"the second re-check's own read must contain `{needed}`")
            if not (0 <= own.find("const auto started = arm_clock_now();") < own.find("read = hook(username);")):
                bad.append("the own read must sample `started` before the read")
            # The two "last" facts are copied into the answer AFTER the read.
            if not (0 <= own.find("const auto finished = arm_clock_now();")
                    < own.find("out.last_not_armed_at = bg_last_not_armed_at_;")):
                bad.append("the own read must copy the last facts into its answer after the read")
        if t.count("SsoOnlyArmRead::kOwnFreshRead") != 2:
            bad.append("SsoOnlyArmRead::kOwnFreshRead must appear exactly twice in auth_routes.cpp "
                       "(the gate's dispatch and the second re-check)")
    if "break_glass_login = gate.admits_password_evaluation();" not in t:
        bad.append("POST /login must decide the break-glass admit with admits_password_evaluation()")
    bad += check_for_test_callers(files)
    if "kArmSnapshotMaxAge{4500}" not in hpp or "return now - read_at <= kArmSnapshotMaxAge;" not in hpp:
        bad.append("kArmSnapshotMaxAge must be 4500 ms and arm_observation_fresh must compare against it")
    return bad


def check(files):
    bad = []
    sites = {}
    for name, t in files.items():
        if name.startswith("auth_db.") or name.startswith("__"):
            continue
        for m in CALL.finditer(t):
            sites.setdefault(name, []).append(m.start())
    if set(sites) != {"auth_routes.cpp"}:
        bad.append(f"verifier callers outside auth_routes.cpp: {sorted(sites)}")
    if "auth_routes.cpp" in files:
        bad += check_routes(files["auth_routes.cpp"])
        bad += check_gate_order(files["auth_routes.cpp"], files.get("auth_routes.hpp", ""),
                                files.get("server.cpp", ""))
        bad += check_arm_recheck(files)
    else:
        bad.append("auth_routes.cpp missing")
    bad += check_source_writes(files)
    return bad


def load():
    out = {}
    for p in sorted(SRC.glob("*.[ch]pp")):
        t = p.read_text(encoding="utf-8", errors="replace")
        # server.cpp holds string literals containing "/*" that make comment stripping eat code,
        # so it is read raw (its pins are call tokens spelled `auth_routes_->set_...(`).
        out[p.name] = t if p.name == "server.cpp" else strip_comments(t)
    return out


def selftest(files, shard=1, shards=1):
    """Mutation N runs in shard N % shards only: one meson entry running them all took ~22 s of
    its 30 s timeout. Every shard still builds every mutation, so a lost anchor fails each one."""
    mutations = itertools.count()

    def caught(m):
        if next(mutations) % shards != shard - 1:
            return True  # another shard's
        return bool(check(m))

    base = files["auth_routes.cpp"]
    failures = []
    for name in ("/login/mfa", "/login/mfa/stepup"):
        for tok in ("mfa_budget_reserve(", "acquire_pbkdf2(", "mfa_budget_refund(",
                    "mfa_budget_note_failure("):
            sp = handler(
                base,
                {"/login/mfa": 'sink.Post("/login/mfa",', "/login/mfa/stepup": 'sink.Post("/login/mfa/stepup"'}[name],
                {"/login/mfa": 'sink.Post("/login/mfa/enroll"', "/login/mfa/stepup": 'sink.Post("/logout"'}[name],
            )
            a, b = sp
            body = base[a:b]
            if tok not in body:
                failures.append(f"selftest cannot find {tok} in {name}")
                continue
            mutated = base[:a] + body.replace(tok, "removed_by_selftest(") + base[b:]
            m = dict(files)
            m["auth_routes.cpp"] = mutated
            if not caught(m):
                failures.append(f"MUTATION NOT DETECTED: {tok} removed from {name}")
    # Moving the gate after the slot must be caught.
    gate_stmt = re.search(
        r"if \(opts\.pre_verify_gate && !opts\.pre_verify_gate\(\)\)\s*return \{[^;]*\};", base)
    if gate_stmt and "int reserved_count = 0;" in base:
        mutated = base.replace(gate_stmt.group(0), "", 1).replace(
            "int reserved_count = 0;", gate_stmt.group(0) + " int reserved_count = 0;", 1)
        m = dict(files)
        m["auth_routes.cpp"] = mutated
        if not caught(m):
            failures.append("MUTATION NOT DETECTED: gate moved after the slot")
    else:
        failures.append("selftest cannot find the gate statement")
    def mut(label, fn_):
        m = dict(files)
        try:
            changed = fn_(m)
        except Exception as e:  # noqa
            failures.append(f"selftest cannot build mutation {label}: {e}")
            return
        if not changed:
            failures.append(f"selftest cannot find the text for: {label}")
        elif not caught(m):
            failures.append(f"MUTATION NOT DETECTED: {label}")

    def sub_cpp(old, new, key="auth_routes.cpp", count=1):
        def f(m):
            if old not in m[key]:
                return False
            m[key] = m[key].replace(old, new, count)
            return True
        return f

    mut("shared refresh queries the submitted name", sub_cpp("const std::string& username = cfg_.break_glass_user;", "const std::string& username = submitted_name;"))
    mut("name test moved before the shared refresh", sub_cpp("SsoOnlyGateResult shared = break_glass_arm_shared_gate();\n    if (username != cfg_.break_glass_user)\n        return out;\n    return shared;", "if (username != cfg_.break_glass_user)\n        return out;\n    SsoOnlyGateResult shared = break_glass_arm_shared_gate();\n    return shared;"))
    # #8215: the reserve-before-verify password shape. Every pin has a mutant.
    mut("reserve call removed", sub_cpp("db->reserve_password_attempt(", "db->removed_by_selftest("))
    mut("reservation not guarded by lockout_active", sub_cpp("if (lockout_active && auth_mgr_.auth_db_ptr()) {", "if (auth_mgr_.auth_db_ptr()) {"))
    mut("verify before reserve", lambda m: m.__setitem__("auth_routes.cpp", m["auth_routes.cpp"].replace("    int reserved_count = 0;", "    (void)auth_mgr_.verify_password(username, password);\n    int reserved_count = 0;", 1)) or True)
    mut("a locked account is still verified", sub_cpp("if (!rsv->reserved) {", "if (false && !rsv->reserved) {"))
    mut("reserve error not fail-closed", sub_cpp("if (!rsv) {", "if (false) {"))
    def err_to_bad(m):
        t = m["auth_routes.cpp"]
        i = t.find("if (!rsv) {")
        j = t.find("PasswordCheckOutcome::kStoreUnavailable", i)
        if i < 0 or j < 0:
            return False
        m["auth_routes.cpp"] = t[:j] + "PasswordCheckOutcome::kBadCredential" + t[j + len("PasswordCheckOutcome::kStoreUnavailable"):]
        return True
    mut("reserve error answers kBadCredential", err_to_bad)
    mut("applied emitted at reserve time", sub_cpp("    int reserved_count = 0;", "    (void)audit_log_for_principal(req, \"auth.lockout.applied\", \"ok\", username, \"\", \"User\", username, \"\");\n    int reserved_count = 0;"))
    mut("applied not gated on the arming reservation", sub_cpp('if (armed_source)\n            emit_lock_applied("source"', 'if (true)\n            emit_lock_applied("source"'))
    mut("refund resets instead of subtracting", sub_cpp("const auto refunded = refund(reserved_count, true);", "const auto refunded = refund(1, true);"))
    mut("success refund not retried", sub_cpp("const auto refunded = refund(reserved_count, true);", "const auto refunded = refund(reserved_count, false);"))
    mut("transient refund retried", sub_cpp("const auto transient_refund = refund(1, false);", "const auto transient_refund = refund(1, true);"))
    mut("guard resolved AFTER the success refund", sub_cpp("reservation_guard.resolve();\n        const auto refunded = refund(reserved_count, true);", "const auto refunded = refund(reserved_count, true);\n        reservation_guard.resolve();"))
    mut("guard resolved AFTER the transient refund", sub_cpp("reservation_guard.resolve();\n        const auto transient_refund = refund(1, false);", "const auto transient_refund = refund(1, false);\n        reservation_guard.resolve();"))
    mut("no applied evidence for an arming attempt whose refund failed", sub_cpp("emit_standing_locks(refunded);", ""))
    mut("standing source lock not evidenced", sub_cpp("if (armed_source && (!r || r->source_locked))", "if (false)"))
    mut("the guard's refund retried", sub_cpp("(void)release(1, false);", "(void)release(1, true);"))
    mut("the reservation guard removed", sub_cpp("} reservation_guard{refund, reserved_count > 0};", "} reservation_guard{refund, false};"))
    mut("guard not resolved on a wrong password", sub_cpp("        reservation_guard.resolve();\n        if (opts.on_bad_credential)", "        if (opts.on_bad_credential)"))
    mut("guard destructor may throw", sub_cpp("            } catch (...) {\n            }", "            } catch (int) {\n            }"))
    mut("record_failed_login comes back", sub_cpp("    int reserved_count = 0;", "    (void)auth_mgr_.auth_db_ptr()->record_failed_login(username, 1, 1);\n    int reserved_count = 0;"))
    mut("cleared written for every success", sub_cpp("reserved_count > 1", "reserved_count > 0"))
    mut("transient not refunded", sub_cpp("const auto transient_refund = refund(1, false);", "const std::optional<AuthDB::PasswordRefund> transient_refund{};"))
    mut("no evidence for an arming transient whose refund failed", sub_cpp("emit_standing_locks(transient_refund);", ""))
    mut("a source-row write outside the helpers", sub_cpp("    int reserved_count = 0;", '    exec("DELETE FROM " "auth.login_source_attempts");\n    int reserved_count = 0;'))
    mut("a stripe lock comes back", sub_cpp("    int reserved_count = 0;", "    std::timed_mutex login_lk; login_lk.try_lock_for(std::chrono::milliseconds(150));\n    int reserved_count = 0;"))
    mut("the old pre-check comes back", sub_cpp("    int reserved_count = 0;", "    (void)auth_mgr_.auth_db_ptr()->lockout_status(username);\n    int reserved_count = 0;"))
    mut("stripe waiter state back in the header", sub_cpp("    void count_budget_refusal(", "    std::atomic<int> stripe_waiters_{0};\n    void count_budget_refusal(", key="auth_routes.hpp"))
    mut("server.cpp: a stripe series comes back", sub_cpp('"global_full"})', '"global_full", "stripe_busy"})', key="server.cpp"))
    mut("over-length shortcut back on the ordinary slot", sub_cpp("} else {\n        pbkdf2_slot.emplace(acquire_pbkdf2(", "} else if (!auth::password_exceeds_max(password)) {\n        pbkdf2_slot.emplace(acquire_pbkdf2("))
    mut("over-length shortcut back on the break-glass slot", sub_cpp("if (break_glass_attempt) {\n        pbkdf2_slot.emplace", "if (break_glass_attempt && !auth::password_exceeds_max(password)) {\n        pbkdf2_slot.emplace"))
    mut("a full lane no longer refuses", sub_cpp("if (!pbkdf2_slot->ok())\n        return {PasswordCheckOutcome::kBusy", "if (false)\n        return {PasswordCheckOutcome::kBusy"))
    # WP03 arm re-check and tri-state gate: each pin has a mutant.
    def move_text(m, text, before, key="auth_routes.cpp"):
        """Cut the first occurrence of `text` and paste it just before `before`."""
        src = m[key]
        if text not in src or before not in src.replace(text, "", 1):
            return False
        src = src.replace(text, "", 1)
        m[key] = src.replace(before, text + " " + before, 1)
        return True

    hsp = handler(base, 'sink.Post("/login/mfa",', 'sink.Post("/login/mfa/enroll"')
    hbody = base[hsp[0]:hsp[1]] if hsp else ""
    g1 = hbody.find(GATE1)
    r1 = hbody.find("mfa_budget_reserve(")
    blk1 = ""
    if g1 >= 0 and r1 > g1:
        o = hbody.rfind("if (entry.break_glass) {", 0, g1)
        e = _block_end(hbody, o + len("if (entry.break_glass) "))
        blk1 = hbody[o:e] if o >= 0 and e > 0 else ""
    g2 = hbody.find(GATE2)
    blk2 = ""
    if g2 >= 0:
        o = hbody.rfind("if (entry.break_glass) {", 0, g2)
        e = _block_end(hbody, o + len("if (entry.break_glass) "))
        blk2 = hbody[o:e] if o >= 0 and e > 0 else ""
    if not blk1 or not blk2:
        failures.append("selftest cannot find the two arm re-check blocks")
    else:
        mut("pending token never records break_glass", sub_cpp("entry.break_glass = break_glass_login;", ""))
        mut("pending token records break_glass = false", sub_cpp("entry.break_glass = break_glass_login;", "entry.break_glass = false;"))
        mut("both arm re-checks disabled", sub_cpp("if (entry.break_glass) {", "if (false && entry.break_glass) {", count=2))
        mut("first arm re-check removed", sub_cpp(blk1, ""))
        mut("second arm re-check removed", sub_cpp(blk2, ""))
        mut("a third arm re-check", sub_cpp(blk2, blk2 + " if (entry.break_glass) { (void)sso_only_local_password_gate(entry.username); }"))
        for i, pos in enumerate([m_.start() for m_ in re.finditer(r"return;", blk1)]):
            mut(f"first re-check refusal {i} without return",
                sub_cpp(blk1, blk1[:pos] + blk1[pos + len("return;"):]))
        mut("first re-check moved after the reserve",
            lambda m: move_text(m, blk1, "bool matched = false;"))
        mut("first re-check moved after the first verifier",
            lambda m: move_text(m, blk1, "if (store_unavailable) {"))
        mut("first re-check accepts an armed answer older than a not-armed read",
            sub_cpp("kBreakGlassArmed && !superseded1) {", "kBreakGlassArmed) {"))
        mut("first re-check never sees a superseded answer",
            sub_cpp("gate1.last_not_armed_at && *gate1.last_not_armed_at >= gate1.read_at;", "false;"))
        mut("first re-check does not record arm1",
            sub_cpp("arm1 = ArmSnapshot{gate1.arm_id, gate1.deadline, gate1.read_at, gate1.read_wall_at};", ""))
        mut("first re-check anchors the wall time after the gate returned",
            sub_cpp("gate1.read_at, gate1.read_wall_at};", "gate1.read_at, arm_wall_clock_now()};"))
        mut("second re-check moved after the mint",
            lambda m: move_text(m, blk2, "if (token.empty()) {"))
        mut("now2 sampled before the second gate call",
            sub_cpp(GATE2 + "\n            const auto now2 = arm_clock_now();",
                    "const auto now2 = arm_clock_now();\n            " + GATE2))
        mut("a second clock sample in the second re-check",
            sub_cpp("now2 < arm1->deadline", "arm_clock_now() < arm1->deadline"))
        for clause in ("now2 < arm1->deadline &&", "arm_observation_fresh(arm1->read_at, now2) &&",
                       "wall2 - arm1->wall_at <= kArmSnapshotMaxAge &&",
                       "gate2.arm_id == arm1->arm_id &&",
                       "!(gate2.last_not_armed_at && *gate2.last_not_armed_at >= arm1->read_at)"):
            mut(f"transient admit clause removed: {clause}",
                sub_cpp(clause, "true &&" if clause.endswith("&&") else "true"))
        mut("the cache hit does not carry the wall time of the read",
            sub_cpp("out.read_wall_at = bg_arm_started_wall_;", ""))
        mut("the cached snapshot's wall time is not recorded",
            sub_cpp("bg_arm_started_wall_ = started_wall;", ""))
        def _late_wall(m):
            k, stmt = "auth_routes.cpp", "const auto started_wall = arm_wall_clock_now();"
            anchor = "bg_arm_started_wall_ = started_wall;"
            if stmt not in m[k] or anchor not in m[k]:
                return False
            m[k] = m[k].replace(stmt, "", 1).replace(anchor, stmt + " " + anchor, 1)
            return True
        mut("the gate samples the wall time after its read, at the cache write", _late_wall)
        mut("the cache serves an armed snapshot older than a not-armed read this server holds",
            sub_cpp("kBreakGlassArmCacheTtl && !superseded) {", "kBreakGlassArmCacheTtl) {"))
        mut("the superseded test never fires",
            sub_cpp("bg_arm_armed_ && bg_last_not_armed_at_ && *bg_last_not_armed_at_ >= bg_arm_started_;", "false;"))
        mut("a second wall sample in the second re-check",
            sub_cpp("wall2 - arm1->wall_at", "arm_wall_clock_now() - arm1->wall_at"))
        mut("wall2 sampled before now2",
            sub_cpp("const auto now2 = arm_clock_now();\n            const auto wall2 = arm_wall_clock_now();",
                    "const auto wall2 = arm_wall_clock_now();\n            const auto now2 = arm_clock_now();"))
        mut("wall time used to admit",
            sub_cpp("(armed_ok || transient_ok);",
                    "(armed_ok || transient_ok || wall2 < arm1->wall_at);"))
        mut("arm1.has_value() dropped from admit",
            sub_cpp("const bool admit = arm1.has_value() &&", "const bool admit ="))
        mut("arm1.has_value() only inside the transient rule",
            sub_cpp("arm1.has_value() && (armed_ok || transient_ok);",
                    "(armed_ok || (arm1.has_value() && transient_ok));"))
        # C-01: the armed branch's supersession test.
        mut("the armed own read skips the supersession test (C-01)",
            sub_cpp("gate2.state == SsoOnlyLocalGate::kBreakGlassArmed &&\n"
                    "                !(gate2.last_not_armed_at && *gate2.last_not_armed_at >= gate2.read_at);",
                    "gate2.state == SsoOnlyLocalGate::kBreakGlassArmed;"))
        mut("the armed own read is superseded against the first check's start, not its own",
            sub_cpp("*gate2.last_not_armed_at >= gate2.read_at);", "*gate2.last_not_armed_at >= arm1->read_at);"))
        mut("admit takes the raw armed state instead of armed_ok",
            sub_cpp("(armed_ok || transient_ok);",
                    "(gate2.state == SsoOnlyLocalGate::kBreakGlassArmed || transient_ok);"))
        # SG-1: the not-armed time is monotonic, own read at its end, shared refresh at its start.
        mut("the shared refresh's not-armed write is not monotonic (SG-1)",
            sub_cpp("if (!bg_last_not_armed_at_ || *bg_last_not_armed_at_ < started)\n"
                    "        bg_last_not_armed_at_ = started;",
                    "bg_last_not_armed_at_ = started;"))
        mut("the own read's not-armed write is not monotonic",
            sub_cpp("if (!bg_last_not_armed_at_ || *bg_last_not_armed_at_ < finished)\n"
                    "                bg_last_not_armed_at_ = finished;",
                    "bg_last_not_armed_at_ = finished;"))
        mut("the shared refresh records its END (UP-1)",
            sub_cpp("*bg_last_not_armed_at_ < started)\n        bg_last_not_armed_at_ = started;",
                    "*bg_last_not_armed_at_ < finished)\n        bg_last_not_armed_at_ = finished;"))
        r2 = blk2.find("if (!admit) {")
        ret2 = blk2.find("return;", r2)
        if r2 < 0 or ret2 < 0:
            failures.append("selftest cannot find the second re-check's refusal")
        else:
            mut("second re-check refusal without return",
                sub_cpp(blk2, blk2[:ret2] + blk2[ret2 + len("return;"):]))
        mut("a call between the second re-check and the mint",
            sub_cpp("admitted_under_transient = gate2.state == SsoOnlyLocalGate::kTransient;",
                    "admitted_under_transient = gate2.state == SsoOnlyLocalGate::kTransient; (void)db->mfa_status(entry.username);"))
        mut("pending_refused counter without labels",
            sub_cpp('"yuzu_auth_break_glass_pending_refused_total",', '"yuzu_auth_break_glass_pending_refused_total").increment(); (void)(0,'))
    mut("/login decides the break-glass admit without the one admit set",
        sub_cpp("break_glass_login = gate.admits_password_evaluation();",
                "break_glass_login = gate.state == SsoOnlyLocalGate::kBreakGlassArmed || gate.state == SsoOnlyLocalGate::kTransient;"))
    mut("the non-empty arm id requirement dropped", sub_cpp("!arm1->arm_id.empty() && ", ""))
    # A production file calling a test seam must be caught (the real tree is scanned once; the
    # mutant adds one rogue production file to that scan).
    prod = load_production_sources()
    m = dict(files)
    m["__production__"] = dict(prod)
    m["__production__"]["server/core/src/rogue_seam_caller.cpp"] = \
        "void f(yuzu::server::AuthRoutes& r) { r.set_arm_clock_for_test(0); }"
    if not caught(m):
        failures.append("MUTATION NOT DETECTED: a production file calls an AuthRoutes test seam")
    m = dict(files)
    m["__production__"] = dict(prod)
    m["__production__"]["server/core/src/auth_routes.cpp"] = \
        prod.get("server/core/src/auth_routes.cpp", "") + "\nvoid g(AuthRoutes& r) { r.reset_break_glass_arm_cache_for_test(); }"
    if not caught(m):
        failures.append("MUTATION NOT DETECTED: auth_routes.cpp itself calls a test seam")
    mut("password-change gate back to != kRefused",
        sub_cpp("return sso_only_local_password_gate(username).admits_password_evaluation();",
                "return sso_only_local_password_gate(username).state != SsoOnlyLocalGate::kRefused;"))
    mut("kTransient added to the admit set",
        sub_cpp(ADMIT_SET, ADMIT_SET[:-1] + " || state == SsoOnlyLocalGate::kTransient;", key="auth_routes.hpp"))
    mut("an operator!= on the gate result",
        sub_cpp("    [[nodiscard]] bool admits_password_evaluation() const noexcept {",
                "    friend bool operator!=(const SsoOnlyGateResult& r, SsoOnlyLocalGate s) { return r.state != s; }\n"
                "    [[nodiscard]] bool admits_password_evaluation() const noexcept {", key="auth_routes.hpp"))
    mut("a conversion operator on the gate result",
        sub_cpp("    [[nodiscard]] bool admits_password_evaluation() const noexcept {",
                "    operator SsoOnlyLocalGate() const { return state; }\n"
                "    [[nodiscard]] bool admits_password_evaluation() const noexcept {", key="auth_routes.hpp"))
    mut("the comparison static_assert term removed",
        sub_cpp("!SsoGateNeComparable<SsoOnlyGateResult, SsoOnlyLocalGate> &&", "", key="auth_routes.hpp"))
    mut("the second re-check back on the shared cache and single flight",
        sub_cpp("sso_only_local_password_gate(entry.username, SsoOnlyArmRead::kOwnFreshRead);",
                "sso_only_local_password_gate(entry.username, SsoOnlyArmRead::kCachedSingleFlight);"))
    mut("the own read without the cap",
        sub_cpp("const bool too_old = armed_now && !arm_observation_fresh(started, finished);",
                "const bool too_old = false;"))
    mut("the own read writes the armed cache",
        sub_cpp("            bg_last_armed_id_ = read.armed_until;\n        }\n        out.arm_id = bg_last_armed_id_;",
                "            bg_last_armed_id_ = read.armed_until;\n            bg_arm_valid_ = true;\n            bg_arm_armed_ = true;\n        }\n        out.arm_id = bg_last_armed_id_;"))
    mut("a failed own read records not armed",
        sub_cpp("if (read.ok && !armed_now) {", "if (!armed_now) {"))
    mut("refresh_busy answers with the facts from before the failed CAS",
        sub_cpp("        {\n            std::lock_guard lk(bg_arm_mu_);\n            out.arm_id = bg_last_armed_id_;\n            out.last_not_armed_at = bg_last_not_armed_at_;\n        }\n        out.state = SsoOnlyLocalGate::kTransient;",
                "        out.state = SsoOnlyLocalGate::kTransient;"))
    mut("the gate cap dropped from the cache hit",
        sub_cpp("if (!arm_observation_fresh(bg_arm_started_, now)) {", "if (false) {"))
    mut("the gate cap dropped from its own read",
        sub_cpp("if (armed_now && !arm_observation_fresh(started, finished)) {", "if (false) {"))
    mut("started sampled after the read",
        sub_cpp("    const auto started = arm_clock_now();", "").__call__ and (lambda m: (
            m.__setitem__("auth_routes.cpp", m["auth_routes.cpp"].replace("    const auto started = arm_clock_now();", "", 1).replace(
                "    const auto finished = arm_clock_now();", "    const auto started = arm_clock_now();\n    const auto finished = arm_clock_now();", 1)) or True)
        if "    const auto started = arm_clock_now();" in m["auth_routes.cpp"] else False))
    mut("kArmSnapshotMaxAge raised", sub_cpp("kArmSnapshotMaxAge{4500}", "kArmSnapshotMaxAge{450000}", key="auth_routes.hpp"))
    mut("the cap records a not-armed observation",
        sub_cpp("out.cause = SsoOnlyTransientCause::kStaleRead;",
                "out.cause = SsoOnlyTransientCause::kStaleRead; bg_last_not_armed_at_ = started;"))
    mut("server.cpp: set_pbkdf2_cap only inside a string literal", sub_cpp("    auth_routes_->set_pbkdf2_cap(sz.cap);", '    const char* x = "auth_routes_->set_pbkdf2_cap(sz.cap);";', key="server.cpp"))
    mut("server.cpp: set_pbkdf2_cap altered argument", sub_cpp("auth_routes_->set_pbkdf2_cap(sz.cap);", "auth_routes_->set_pbkdf2_cap(4);", key="server.cpp"))
    mut("server.cpp: sizing computed with a constant per-source cap", sub_cpp("login_sizing(pool_max, cfg_.auth_pbkdf2_per_source_cap)", "login_sizing(pool_max, 1)", key="server.cpp"))
    # A new caller elsewhere must be caught too.
    m = dict(files)
    m["rogue.cpp"] = "void f(){ db->mfa_verify_login_code(u, c); }"
    if not caught(m):
        failures.append("MUTATION NOT DETECTED: rogue verifier caller")
    return failures


def check_shards_registered(meson, shards):
    """A shard missing from tests/meson.build would leave its mutations unrun with every test green."""
    live = re.sub(r"#.*", "", meson)  # a commented-out entry does not run
    got = sorted(re.findall(r"'--selftest-shard',\s*'(\d+/\d+)'", live))
    want = sorted(f"{k}/{shards}" for k in range(1, shards + 1))
    return [] if got == want else [f"tests/meson.build must register selftest shards {want}, found {got}"]


def main(argv):
    """No arguments: every mutation. `--selftest-shard K/N`: the real check plus shard K."""
    shard, shards, bad = 1, 1, []
    if argv:
        m = re.fullmatch(r"([1-9]\d*)/([1-9]\d*)", argv[1]) if len(argv) == 2 else None
        if argv[0] != "--selftest-shard" or not m or int(m[1]) > int(m[2]):
            print("usage: [--selftest-shard K/N]")
            return 2
        shard, shards = int(m[1]), int(m[2])
        meson = pathlib.Path(__file__).with_name("meson.build").read_text(encoding="utf-8")
        bad = check_shards_registered(meson, shards)
    files = load()
    bad += check(files) + selftest(files, shard, shards)
    if bad:
        print("\n".join(bad))
        return 1
    print("ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
