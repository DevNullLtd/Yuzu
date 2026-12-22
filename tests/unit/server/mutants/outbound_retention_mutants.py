#!/usr/bin/env python3
"""Mutation suite for the outbound request retention (PR 1.10): the two guarded prune passes, the
terminal-state expression, the dedup tombstone trigger and the key lookup that answers from it.

Each mutant is one patch (or a few, on different files) applied to a COPY of the server sources in
a fresh temporary directory. The sources under test and the two test files (the retention cases
and the request store cases) are compiled with the compile commands of an existing build
directory, the runner's own main, and linked against that build's libraries; only those objects
come from the copy. The real files are only ever read: their SHA-256 is checked before and after.

  * The unmodified copy (baseline) must pass, run at least one case and skip none.
  * A mutant is KILLED when the build succeeds, the run reports the baseline's case count and at
    least one case fails. A build failure, a timeout, a crash or a patch whose anchor is not found
    exactly once is an ERROR, never a kill.
  * The lexical mutants (wiring, and the one that equals a build mutant in behaviour) are judged
    by the retention gate (tests/test_outbound_retention_lexical.py) on patched text, as the
    wiring mutants of the sibling suite are judged by the seam gate: KILLED when the gate is clean
    on the real tree and reports a finding on the patched one. No build.

Patches find their anchors in the token stream of the real files (the helpers of the gate), so a
change of layout does not move them; the few that are text patterns name the text they match.
Every anchor must occur exactly once or the mutant is an ERROR.

The store cases need Postgres: YUZU_TEST_POSTGRES_DSN must be set
(docs/postgres-store-playbook.md step 7).

Not a meson test: it is run by hand, one C++ build at a time:
  nice -n 19 python3 <this file> --build DIR --report FILE

usage: outbound_retention_mutants.py --build DIR [--only SUBSTR] [--jobs N] [--report FILE]
--build is a configured and built meson directory whose source tree is at the commit under test.
Exit 0 only when the baseline passes and every selected mutant is killed.
"""
import argparse
import concurrent.futures
import hashlib
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
SRC = "server/core/src"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


G = _load("outbound_retention_gate", REPO / "tests/test_outbound_retention_lexical.py")
SIBLING = _load("outbound_request_mutants_sibling", HERE / "outbound_request_mutants.py")
Build = SIBLING.Build  # the compile and link commands of an existing build directory

SOURCES = tuple(f"{SRC}/{n}.cpp" for n in ("outbound_request_retention", "outbound_request_store"))
TESTS = ("tests/unit/test_runner_main.cpp",) + tuple(
    f"tests/unit/server/{n}.cpp" for n in ("test_outbound_request_retention",
                                           "test_outbound_request_store"))

RET_HPP, RET_CPP = "outbound_request_retention.hpp", "outbound_request_retention.cpp"
STORE_HPP, STORE_CPP = "outbound_request_store.hpp", "outbound_request_store.cpp"
SERVER = "server.cpp"
REQ = "outbound_request_store.request"
TOMB = "outbound_request_store.dedup_tombstone"


# --- patch helpers: each returns a function text -> text that raises ValueError on a bad anchor ---
def _values():
    """Constants of the real retention files, so a spec's target resolves through them."""
    defs, types = {}, {}
    for rel in (G.STORE_HPP, G.RETENTION_HPP, G.RETENTION_CPP):
        d, t = G.const_defs(G.tokenize((REPO / rel).read_text(encoding="utf-8")))
        for k, v in d.items():
            defs.setdefault(k, v)
            types.setdefault(k, t[k])
    return G.Values(defs, types)


def sub_once(pattern, repl, flags=0):
    """Replace the one match of regex `pattern`."""
    def fn(text):
        found = list(re.finditer(pattern, text, flags))
        if len(found) != 1:
            raise ValueError(f"anchor found {len(found)} times: {pattern[:70]!r}")
        m = found[0]
        return text[:m.start()] + (m.expand(repl) if isinstance(repl, str) else repl(m)) + text[m.end():]
    return fn


def replace_once(old, new):
    def fn(text):
        if text.count(old) != 1:
            raise ValueError(f"anchor found {text.count(old)} times: {old[:70]!r}")
        return text.replace(old, new)
    return fn


def set_const(name, new_init):
    """Replace the initialiser of constant `name` with the C++ text `new_init`."""
    def fn(text):
        defs, _ = G.const_defs(G.tokenize(text))
        if name not in defs:
            raise ValueError(f"constant {name} is not defined here")
        value = defs[name]
        return text[:value[0].pos] + new_init + text[value[-1].end:]
    return fn


def edit_sql_const(name, edit):
    """Replace the string constant `name` by a literal holding edit(old text); `edit` must change
    it."""
    def fn(text):
        toks = G.tokenize(text)
        defs, _ = G.const_defs(toks)
        if name not in defs:
            raise ValueError(f"constant {name} is not defined here")
        value = defs[name]
        old = "".join(t.text for t in value if t.kind == "str")
        new = edit(old)
        if new == old:
            raise ValueError(f"the edit of {name} changed nothing")
        return text[:value[0].pos] + 'R"MUT(' + new + ')MUT"' + text[value[-1].end:]
    return fn


def _spec_field(text, target, field):
    toks = G.tokenize(text)
    values = _values()
    hits = [b for b in G.spec_blocks(toks)
            if values.string_of(b["fields"].get("target_table", [])) == target]
    if len(hits) != 1:
        raise ValueError(f"expected one spec for {target}, found {len(hits)}")
    value = hits[0]["fields"].get(field)
    if not value:
        raise ValueError(f"the spec for {target} has no .{field}")
    return value


def set_field(target, field, new_text):
    """Replace the value of .field in the spec whose target table is `target`."""
    def fn(text):
        value = _spec_field(text, target, field)
        repl = new_text(text[value[0].pos:value[-1].end]) if callable(new_text) else new_text
        return text[:value[0].pos] + repl + text[value[-1].end:]
    return fn


def copy_field(target, field, from_target):
    """Give the spec of `target` the text of the same field of the spec of `from_target`."""
    def fn(text):
        src = _spec_field(text, from_target, field)
        text_of_src = text[src[0].pos:src[-1].end]
        return set_field(target, field, text_of_src)(text)
    return fn


def neutralise_tombstone_assert():
    """static_assert(kTombstoneRetention... >= kMaxDedupWindow) made always true, so a shortened
    tombstone window compiles; with the assert in place the mutant would be a build error."""
    def fn(text):
        toks = G.tokenize(text)
        for i, t in enumerate(toks):
            if t.kind == "id" and G.base(t.text) == "static_assert" and toks[i + 1].text == "(":
                inner = toks[i + 2:G.match_close(toks, i + 1)]
                if any(x.kind == "id" and G.base(x.text).startswith("kTombstoneRetention")
                       for x in inner):
                    return text[:toks[i + 1].end] + "true || " + text[toks[i + 1].end:]
        raise ValueError("no static_assert on kTombstoneRetention here")
    return fn


def remove_job_assertion(text):
    toks = G.tokenize(text)
    block = G.server_block(toks)
    if isinstance(block, str):
        raise ValueError(block)
    a = block["assert_idx"]
    end = toks[a + 3].end  # YUZU_ASSERT_BACKGROUND_JOB ( "name" )
    if toks[a + 4].text == ";":
        end = toks[a + 4].end
    return text[:toks[a].pos] + text[end:]


def remove_stop_checks(text):
    toks = G.tokenize(text)
    block = G.server_block(toks)
    if isinstance(block, str):
        raise ValueError(block)
    lo, hi = toks[block["header"]].pos, toks[block["scope"][1]].end
    region, n = re.subn(r"!\s*stop_requested_\s*\.\s*load\s*\([^)]*\)", "true", text[lo:hi])
    if n == 0:
        raise ValueError("no stop_requested_ check in the retention block")
    return text[:lo] + region + text[hi:]


def retention_reset_after_store(text):
    toks = G.tokenize(text)
    resets = G.member_call(toks, "outbound_request_retention_", "reset")
    stores = G.member_call(toks, "outbound_request_store_", "reset")
    if len(resets) != 1 or not stores:
        raise ValueError("expected one retention reset and a request store reset")
    r, s = resets[0], stores[-1]
    r_end = toks[G.match_close(toks, r + 3)].end
    if toks[G.match_close(toks, r + 3) + 1].text == ";":
        r_end = toks[G.match_close(toks, r + 3) + 1].end
    s_end = toks[G.match_close(toks, s + 3) + 1].end
    stmt = text[toks[r].pos:r_end]
    if not s > r:
        raise ValueError("the retention is not reset before the store")
    return text[:toks[r].pos] + text[r_end:s_end] + " " + stmt + text[s_end:]


REQUEST_ONLY_LOOKUP = ('"SELECT id::text, state, encode(payload_digest, \'hex\') '
                       'FROM outbound_request_store.request '
                       'WHERE namespace_key = decode($1, \'hex\') AND caller_key = $2"')

# name, [(candidate files under server/core/src, patch, required)]
MUTANTS = [
    # 1 the row window shortened to one day (the dedup-limit assert is not on this constant)
    ("01-row-window-1-day", [
        ((RET_HPP, RET_CPP), set_const("kRowRetention", "std::chrono::hours{24}"), True),
        ((RET_HPP, RET_CPP), neutralise_tombstone_assert(), False)]),
    # 2 the state filter removed from the prune expression: a request that has not ended is prunable
    ("02-state-filter-removed", [
        ((STORE_HPP,), edit_sql_const(
            "kPrunableAtSql", lambda s: re.sub(r"state\s+IN\s*\([^)]*\)\s*AND\s+", "", s, count=1)),
         True)]),
    # 3 an ended request whose audit row is owed is prunable
    ("03-audit-owed-not-excluded", [
        ((STORE_HPP,), edit_sql_const(
            "kPrunableAtSql", lambda s: re.sub(r"\s*AND\s+NOT\s+audit_owed\b", "", s, count=1)),
         True)]),
    ("03b-submit-audit-owed-not-excluded", [
        ((STORE_HPP,), edit_sql_const(
            "kPrunableAtSql", lambda s: re.sub(r"\s*AND\s+NOT\s+submit_audit_owed\b", "", s, count=1)),
         True)]),
    # 4, 5 a missing anchor proceeds instead of declining
    ("04-request-pass-proceeds-without-an-anchor", [
        ((RET_CPP,), set_field(REQ, "missing_anchor",
                               lambda old: old.replace("Decline", "Proceed")), True)]),
    ("05-tombstone-pass-proceeds-without-an-anchor", [
        ((RET_CPP,), set_field(TOMB, "missing_anchor",
                               lambda old: old.replace("Decline", "Proceed")), True)]),
    # 6 the cap removed (set to a billion rows)
    ("06-request-cap-removed", [
        ((RET_CPP,), set_field(REQ, "cap_per_pass", "1'000'000'000"), True)]),
    # 7 the trigger body does nothing
    ("07-trigger-body-does-nothing", [
        ((STORE_CPP,), sub_once(r"IF\s+OLD\.caller_key\s+IS\s+NOT\s+NULL",
                                "IF false AND OLD.caller_key IS NOT NULL"), True)]),
    # 8 the trigger writes the namespace key where the payload digest belongs (both 32 bytes)
    ("08-trigger-writes-the-wrong-digest-column", [
        ((STORE_CPP,), sub_once(r"\bOLD\.payload_digest\b", "OLD.namespace_key"), True)]),
    # 9 the trigger tombstones a request that has not ended (the state test is removed)
    ("09-trigger-tombstones-any-state", [
        ((STORE_CPP,), sub_once(r"AND\s+OLD\.state\s+IN(?:\s|\")+\([^)]*\)\s*THEN", "THEN"), True)]),
    # 10 enqueue reads the live request only; 11 find_by_key reads the live request only
    ("10-enqueue-ignores-the-tombstone", [
        ((STORE_CPP,), replace_once("conn, kKeyLookupSql,", "conn, " + REQUEST_ONLY_LOOKUP + ","),
         True)]),
    ("11-find-by-key-ignores-the-tombstone", [
        ((STORE_CPP,), replace_once("lease.get(), kKeyLookupSql,",
                                    "lease.get(), " + REQUEST_ONLY_LOOKUP + ","), True)]),
    # 12 a repeat of a key with another payload is not a conflict (the compare is shared by the
    # live and the tombstone answer)
    ("12-digest-compare-removed", [
        ((STORE_CPP,), replace_once("if (e.payload_digest_hex != payload_hex) {", "if (false) {"),
         True)]),
    # 13 the tombstone window shortened to one day
    ("13-tombstone-window-1-day", [
        ((RET_HPP, RET_CPP), set_const("kTombstoneRetention", "std::chrono::hours{24}"), True),
        ((RET_HPP, RET_CPP), neutralise_tombstone_assert(), True)]),
    # 15 the step floor scaled to the window
    ("15-big-step-floor-is-the-window", [
        ((RET_CPP,), set_field(REQ, "big_step_floor", "kRowRetentionMs"), True)]),
    # 16 the implausibility bound copied from the window
    ("16-implausibility-bound-is-the-window", [
        ((RET_CPP,), set_field(REQ, "implausibility_bound", "kRowRetentionMs"), True)]),
    # 17 the cascade removed: the attempt rows block the delete (and the probe refuses the store)
    ("17-cascade-removed", [
        ((STORE_CPP,), sub_once(r"\s+ON\s+DELETE\s+CASCADE", ""), True)]),
    # 18 the two passes share one advisory lock key
    ("18-advisory-keys-equal", [
        ((RET_CPP,), copy_field(TOMB, "advisory_lock_key", REQ), True)]),
]

# Judged by the retention gate on patched text. (name, [(file, patch)]).
LEXICAL_MUTANTS = [
    # 14 the tombstone pass takes the row window. Both windows are 30 days, so no test can tell
    # the two constants apart: the gate pins the name.
    ("14-tombstone-pass-uses-the-row-window", [
        (G.RETENTION_CPP, set_field(TOMB, "retention_window", "kRowRetentionMs"))]),
    # 18 again, as text: the same two keys
    ("18L-advisory-keys-equal", [(G.RETENTION_CPP, copy_field(TOMB, "advisory_lock_key", REQ))]),
    # 19 the prune block outside the job assertion, or without the stop check, or the instance
    # reset after the store
    ("19a-prune-block-without-the-job-assertion", [(G.SERVER_CPP, remove_job_assertion)]),
    ("19b-prune-block-without-the-stop-check", [(G.SERVER_CPP, remove_stop_checks)]),
    ("19c-retention-reset-after-the-request-store", [(G.SERVER_CPP, retention_reset_after_store)]),
    # 20 the tombstone lookup in a second statement after the request lookup. The held-transaction
    # case cannot tell one statement from two (no commit can land between them without a hook), so
    # the gate pins the single statement.
    ("20-tombstone-lookup-in-a-second-statement", [
        (G.STORE_CPP, sub_once(r'"UNION\s+ALL\s*"', '""; constexpr const char* kSecondStatement ='))]),
]


def hashes():
    files = [REPO / SRC / SERVER] + sorted((REPO / SRC).glob("outbound_*"))
    files += [REPO / t for t in TESTS]
    files += [REPO / "tests/test_outbound_retention_lexical.py"]
    return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}


def resolve(name, patches):
    """{file name: [patch functions]} for a build mutant: each patch lands on the one candidate
    file it applies to; a required patch that applies nowhere, or to two files, is an error."""
    plan = {}
    for candidates, fn, required in patches:
        hits = []
        for c in candidates:
            try:
                fn((REPO / SRC / c).read_text(encoding="utf-8"))
                hits.append(c)
            except ValueError as e:
                last = e
        if len(hits) > 1:
            raise ValueError(f"{name}: the patch applies to {len(hits)} files: {hits}")
        if not hits:
            if required:
                raise ValueError(f"{name}: {last}")
            continue
        plan.setdefault(hits[0], []).append(fn)
    return plan


def build_and_run(build, args, work, name, plan, cache):
    """(case count, failed count, skipped count) of the patched copy; raises otherwise. `cache`
    holds the baseline objects, reused for every unit the patch cannot reach."""
    tree = work / name
    shutil.copytree(REPO / SRC, tree / SRC)
    shutil.copytree(REPO / "tests/unit", tree / "tests/unit", ignore=shutil.ignore_patterns("*.cpp"))
    for rel in TESTS:
        shutil.copy(REPO / rel, tree / rel)
    for fname, fns in plan.items():
        path = tree / SRC / fname
        text = path.read_text(encoding="utf-8")
        for fn in fns:
            text = fn(text)
        path.write_text(text, encoding="utf-8")
    header_touched = any(f.endswith(".hpp") for f in plan)
    objects, todo = [], []
    for rel in SOURCES + TESTS:
        reuse = rel in cache and plan and not header_touched and Path(rel).name not in plan
        out = cache[rel] if reuse else tree / (Path(rel).stem + ".o")
        objects.append(out)
        if not reuse:
            todo.append((rel, out))
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for f in [pool.submit(build.compile, rel, tree, out) for rel, out in todo]:
            f.result()
    if not plan:
        cache.update(dict(zip(SOURCES + TESTS, objects)))
    exe = tree / "t"
    build.link(objects, exe)
    run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=1800)
    out = run.stdout + run.stderr
    ok = re.search(r"^All tests passed \(\d+ assertions? in (\d+) test cases?\)", out, re.M)
    if ok and run.returncode == 0:
        return int(ok.group(1)), 0, 0
    bad = re.search(r"^test cases:\s+(\d+) \|.*$", out, re.M)
    if bad and run.returncode >= 0:
        line = bad.group(0)
        failed = re.search(r"(\d+) failed", line)
        skipped = re.search(r"(\d+) skipped", line)
        return (int(bad.group(1)), int(failed.group(1)) if failed else 0,
                int(skipped.group(1)) if skipped else 0)
    raise RuntimeError(f"{name}: no usable test summary (rc {run.returncode}):\n{out[-2000:]}")


def lexical_mutant(name, patches):
    """True when the gate is clean on the real tree and reports something new on the patched one."""
    srcs = G.sources(REPO)
    base_findings = G.problems(srcs)
    if base_findings:
        raise RuntimeError(f"{name}: the gate is not clean on the real tree: {base_findings[:2]}")
    patched = dict(srcs)
    for rel, fn in patches:
        patched[rel] = fn(patched[rel])
    return bool([p for p in G.problems(patched) if p not in base_findings])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", required=True, type=Path)
    ap.add_argument("--only", default="")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--report")
    args = ap.parse_args()
    if not os.environ.get("YUZU_TEST_POSTGRES_DSN"):
        print("YUZU_TEST_POSTGRES_DSN is not set: the store mutants would survive by skipping")
        return 2
    before = hashes()
    selected = [m for m in MUTANTS if args.only in m[0]]
    lexical = [m for m in LEXICAL_MUTANTS if args.only in m[0]]
    if not selected and not lexical:
        print("no mutant matches --only")
        return 2
    commit = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True,
                            text=True).stdout.strip()
    dirty = subprocess.run(["git", "-C", str(REPO), "status", "--porcelain"], capture_output=True,
                           text=True).stdout.strip()
    lines = [f"commit {commit}" + (" (tree NOT clean)" if dirty else " (clean tree)")]

    def note(line):
        print(line, flush=True)
        lines.append(line)

    build = Build(args.build)
    ok = True
    with tempfile.TemporaryDirectory(prefix="yuzu_test_mut_") as td:
        work, cache = Path(td), {}
        cases, failed, skipped = build_and_run(build, args, work, "baseline", {}, cache)
        note(f"baseline: {cases} cases, {failed} failed, {skipped} skipped")
        if failed or skipped or not cases:
            ok = False
        else:
            for name, patches in selected:
                try:
                    plan = resolve(name, patches)
                    n, f, _ = build_and_run(build, args, work, name, plan, cache)
                    verdict = (f"KILLED (run, {f} cases failed)" if n == cases and f
                               else f"SURVIVED ({n} cases, {f} failed)")
                except (RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
                    verdict = f"ERROR: {e}"
                ok = ok and verdict.startswith("KILLED")
                note(f"{name}: {verdict}")
                shutil.rmtree(work / name, ignore_errors=True)
            for name, patches in lexical:
                try:
                    killed = lexical_mutant(name, patches)
                    verdict = "KILLED (retention gate)" if killed else "SURVIVED"
                except (RuntimeError, ValueError) as e:
                    killed, verdict = False, f"ERROR: {e}"
                ok = ok and killed
                note(f"{name}: {verdict}")
    if hashes() != before:
        note("ERROR: a real source file changed during the run")
        ok = False
    scope = "PARTIAL RUN" if args.only else "ALL MUTANTS KILLED"
    note(scope if ok else "FAILED")
    if args.report:
        Path(args.report).write_text("\n".join(lines) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
