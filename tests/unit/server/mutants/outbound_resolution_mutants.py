"""Mutation suite for operator resolution of outbound requests: cancel and resolve (PR 1.9).

Each mutant is one text patch applied to a COPY of the server sources in a fresh temporary
directory. The sources under test and the store, service, route, MCP tool, policy and step-up test
files are compiled with the compile commands of an existing build directory, the runner's own
main, and linked against that build's libraries; only those objects come from the copy. The
runner is given the case filter CASE_FILTER, so the baseline and every mutant run only the cases
that decide a kill; the whole server test binary is never run. The real files are only ever read:
their SHA-256 is checked before and after.

  * The unmodified copy (baseline) must pass, run at least one case and skip none.
  * A mutant is KILLED when the build succeeds, the run reports the baseline's case count and at
    least one case fails. Two other outcomes also count as a kill, and are reported as such: a
    compile failure of a test translation unit whose error is a static assertion in a header the
    compile names (the patched one, or one that cross-checks it)
    ("KILLED (compile: static_assert in <header>)"), and a run that aborts (negative
    return code) after printing a failed Catch2 assertion or the nlohmann json index assertion
    ("KILLED (run, aborted after a failed assertion)"). Any other build failure, a timeout, a
    crash with no failed assertion in its output or a patch whose anchor is not found exactly
    once is an ERROR, never a kill.

The Postgres-backed resolution cases (the store cases that kill mutants 01 to 10, and the MCP
tool cases that run the service) need Postgres: YUZU_TEST_POSTGRES_DSN must be set
(docs/postgres-store-playbook.md step 7). Every other [pg] case is outside the filter.

Not a meson test: it is run by hand, one C++ build at a time:
  nice -n 19 python3 <this file> --build DIR --report FILE

usage: outbound_resolution_mutants.py [--check-anchors] [--baseline-only] --build DIR [--only SUBSTR]
                                      [--jobs N] [--report FILE]
--build is a configured and built meson directory whose source tree is at the commit under test.
--check-anchors only reads the real sources and reports every patch anchor that does not occur
exactly once; it builds and runs nothing.
--baseline-only builds, links and runs the unmodified copy, prints its case count, and stops (no
mutant). Run it as soon as the suite is written or changed, before a final run:
  YUZU_TEST_POSTGRES_DSN=... nice -n 19 python3 tests/unit/server/mutants/outbound_resolution_mutants.py \\
    --build DIR --baseline-only --report FILE
Exit 0 only when the baseline passes and every selected mutant is killed.
"""
import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
SRC = "server/core/src"
SOURCES = tuple(f"{SRC}/{n}.cpp" for n in (
    "outbound_request_store", "outbound_resolution_service", "outbound_resolution_routes",
    "mcp_tools_outbound"))
TESTS = ("tests/unit/test_runner_main.cpp",) + tuple(f"tests/unit/server/{n}.cpp" for n in (
    "test_outbound_request_store_resolution", "test_outbound_resolution_service",
    "test_outbound_resolution_routes", "test_outbound_request_routes", "test_mcp_tools_outbound",
    "test_mcp_step_up_policy", "test_step_up_policy"))
# Every case that is not Postgres-backed, plus the Postgres-backed resolution cases (the store and
# MCP tool cases tagged outbound_resolution); the rest of the Postgres cases are not needed here.
CASE_FILTER = "~[pg],[outbound_resolution]"

STORE = "outbound_request_store.cpp"
SERVICE = "outbound_resolution_service.cpp"
ROUTES = "outbound_resolution_routes.cpp"
MCP = "mcp_tools_outbound.cpp"

# The tails of the three resolve statements, each one anchor that occurs once in the store: the
# `NOT audit_owed` guard (mutants 30 to 32 drop it), the state, the attempt number and the reason
# the statement binds.
DELIVERED_TAIL = (
    "AND NOT audit_owed AND \"\n        \"state = 'needs_resolution' AND attempt_no = $2::integer "
    "RETURNING state, generation\",\n        {std::string{id}, std::to_string(attempt_no), "
    "std::string{reason::kOperatorDelivered}")
SEND_AGAIN_TAIL = (
    "AND NOT audit_owed AND \"\n        \"state = 'needs_resolution' AND attempt_no = $2::integer AND "
    "probe_deadline IS NULL AND \"\n        \"NOT duplicate_found RETURNING state, generation\",\n        {std::string{id}, std::to_string(attempt_no), "
    "std::string{reason::kOperatorResend}")
ABANDON_TAIL = (
    "AND NOT audit_owed AND state = 'needs_resolution' AND attempt_no = $2::integer \"")

# The supervised tier's one rule in mcp_policy.hpp: a ticket for every pair that is not a Read and not
# exempt. The pair mutants make one pair exempt.
SUPERVISED_RULE = ("        if (operation == \"Read\") return false;\n"
                   "        return !approval_exempt_pair(securable_type, operation);")

# name, file, [(old, new)]
MUTANTS = [
    ("01-cancel-allowed-on-sending", STORE, [
        ("\"((state IN ('pending','retry_wait') AND attempt_token IS NULL) OR \"",
         "\"((state IN ('pending','retry_wait','sending') AND true) OR \"")]),
    ("02-delivered-state-guard-removed", STORE, [
        (DELIVERED_TAIL, DELIVERED_TAIL.replace("state = 'needs_resolution' AND ", "true AND ", 1))]),
    ("03-send-again-state-guard-removed", STORE, [
        (SEND_AGAIN_TAIL, SEND_AGAIN_TAIL.replace("state = 'needs_resolution' AND ", "true AND ", 1))]),
    ("04-abandon-state-guard-removed", STORE, [
        (ABANDON_TAIL, ABANDON_TAIL.replace("state = 'needs_resolution' AND ", "", 1))]),
    ("05-delivered-attempt-no-check-removed", STORE, [
        (DELIVERED_TAIL, DELIVERED_TAIL.replace("attempt_no = $2::integer", "$2::integer = $2::integer", 1))]),
    ("06-send-again-attempt-no-check-removed", STORE, [
        (SEND_AGAIN_TAIL, SEND_AGAIN_TAIL.replace("attempt_no = $2::integer", "$2::integer = $2::integer", 1))]),
    ("07-abandon-attempt-no-check-removed", STORE, [
        (ABANDON_TAIL, ABANDON_TAIL.replace("attempt_no = $2::integer", "$2::integer = $2::integer", 1))]),
    ("08-generation-not-incremented", STORE, [
        # The replay statement has the same text one indent deeper, so the anchor starts at the
        # line break and the 8-space indent of the send-again statement.
        ("outcome_reason = $3, \"\n        \"generation = generation + 1, attempt_token = NULL",
         "outcome_reason = $3, \"\n        \"generation = generation, attempt_token = NULL")]),
    ("09-expires-at-not-reset", STORE, [
        # The replay statement continues with `AND state = 'dead'` on the line after this one; the
        # send-again statement continues with `NOT audit_owed`.
        ("next_attempt_at = now(), expires_at = now() + make_interval(secs => \"\n        \"$4::double precision), updated_at = now() WHERE id = $1::uuid AND NOT audit_owed AND \"",
         "next_attempt_at = now(), expires_at = expires_at - make_interval(secs => \"\n        \"$4::double precision), updated_at = now() WHERE id = $1::uuid AND NOT audit_owed AND \"")]),
    # Not a mutant: dropping "attempt_token = NULL, claim_expires_at = NULL" from the send-again
    # UPDATE changes nothing observable. The statement only matches `needs_resolution` rows, and
    # the schema constraint request_sending_has_claim already forces a NULL token and claim on
    # every row that is not `sending`, so the two assignments are defensive and unreachable.
    ("11-duplicate-risk-check-removed", SERVICE, [
        ("if (plan.kind == Plan::Kind::SendAgain && !command.confirm_duplicate_risk) {",
         "if (false && plan.kind == Plan::Kind::SendAgain && !command.confirm_duplicate_risk) {")]),
    ("12-attempted-audit-fail-open", SERVICE, [
        ("if (!write(\"attempted\", std::string{}))", "if (false && !write(\"attempted\", std::string{}))")]),
    ("13-reference-copied-into-audit-row", SERVICE, [
        ("    if (!plan.note.empty())\n        base += \" note=\" + audit_token(plan.note);",
         "    base += \" ref=\" + plan.ref;\n    if (!plan.note.empty())\n        base += \" note=\" + audit_token(plan.note);")]),
    ("14-repeat-not-detected", SERVICE, [
        ("    if (is_repeat(*head))\n        return repeat_result(*head);",
         "    if (false && is_repeat(*head))\n        return repeat_result(*head);")]),
    ("15-attempt-mismatch-not-reported", SERVICE, [
        ("attempt_no != plan.expected_attempt_no) {", "attempt_no != plan.expected_attempt_no && false) {")]),
    ("16-in-flight-not-reported", SERVICE, [
        ("            if (state == RequestState::Sending)\n                error = ResolutionError::InFlight;", "")]),
    ("17-outcome-audit-failure-not-counted", SERVICE, [
        ("        if (metrics_ != nullptr)\n            metrics_->counter(std::string{kResolutionAuditFailuresMetric},",
         "        if (false && metrics_ != nullptr)\n            metrics_->counter(std::string{kResolutionAuditFailuresMetric},")]),
    ("18-route-skips-permission", ROUTES, [
        ('if (!deps_.perm_fn(req, res, kTargetType, "Write"))', 'if (false && !deps_.perm_fn(req, res, kTargetType, "Write"))')]),
    ("19-route-asks-read-not-write", ROUTES, [
        ('if (!deps_.perm_fn(req, res, kTargetType, "Write"))', 'if (!deps_.perm_fn(req, res, kTargetType, "Read"))')]),
    ("20-cancel-step-up-row-removed", "step_up_policy.hpp", [
        ('    {"POST",   R"(/api/v1/outbound/requests/([0-9A-Za-z-]{1,64})/cancel)",       '
         'StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/outbound/requests/{id}/cancel"},\n', "")]),
    ("21-resolve-step-up-row-removed", "step_up_policy.hpp", [
        ('    {"POST",   R"(/api/v1/outbound/requests/([0-9A-Za-z-]{1,64})/resolve)",      '
         'StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/outbound/requests/{id}/resolve"},\n', "")]),
    ("22-supervised-write-pair-removed", "mcp_policy.hpp", [
        (SUPERVISED_RULE,
         '        if (operation == "Read") return false;\n'
         '        if (securable_type == "OutboundRequest" && operation == "Write") return false;\n'
         '        return !approval_exempt_pair(securable_type, operation);')]),
    ("23-operator-tier-allowed-write", "mcp_policy.hpp", [
        ('    if (mcp_tier == "operator") {\n        if (operation == "Read") return true;\n',
         '    if (mcp_tier == "operator") {\n        if (operation == "Read") return true;\n'
         '        if (securable_type == "OutboundRequest" && operation == "Write") return true;\n')]),
    ("24-resolve-tool-service-scope-open", MCP, [
        ('ServiceScopeClass::denied, ToolEffect::Destructive, true, "Resolve outbound request",',
         'ServiceScopeClass::global_safe, ToolEffect::Destructive, true, "Resolve outbound request",')]),
    ("25-resolution-retry-after-dropped", MCP, [
        ('refusal.message, remediation,\n                             /*retry_after_ms=*/wait_ms, {}, audit_ok));',
         'refusal.message, remediation,\n                             /*retry_after_ms=*/-1, {}, audit_ok));')]),
    ("26-resolve-tool-destructive-hint-dropped", MCP, [
        ('ServiceScopeClass::denied, ToolEffect::Destructive, true, "Resolve outbound request",',
         'ServiceScopeClass::denied, ToolEffect::Additive, true, "Resolve outbound request",')]),
    ("27-cancel-tool-destructive-hint-dropped", MCP, [
        ('ServiceScopeClass::denied, ToolEffect::Destructive, true, "Cancel outbound request",',
         'ServiceScopeClass::denied, ToolEffect::Additive, true, "Cancel outbound request",')]),
    ("28-cancel-takes-a-request-that-owes-its-row", STORE, [
        ("\"updated_at = now() WHERE id = $1::uuid AND NOT audit_owed AND \"\n        \"((state IN",
         "\"updated_at = now() WHERE id = $1::uuid AND \"\n        \"((state IN")]),
    # 29: after the owed row is stored the change is not made again
    ("29-change-not-made-again-after-the-owed-row", SERVICE, [
        ("        if (step == Step::Refuse)\n            return deny(\n                now->state, now->attempt_no,",
         "        if (step != Step::Retry)\n            return deny(\n                now->state, now->attempt_no,")]),
    # 30 to 32: a resolve statement takes a request that still owes the sender's outcome row
    ("30-delivered-takes-a-request-that-owes-its-row", STORE, [
        (DELIVERED_TAIL, DELIVERED_TAIL.replace("AND NOT audit_owed AND ", "AND ", 1))]),
    ("31-send-again-takes-a-request-that-owes-its-row", STORE, [
        (SEND_AGAIN_TAIL, SEND_AGAIN_TAIL.replace("AND NOT audit_owed AND ", "AND ", 1))]),
    ("32-abandon-takes-a-request-that-owes-its-row", STORE, [
        (ABANDON_TAIL, ABANDON_TAIL.replace("AND NOT audit_owed AND ", "AND ", 1))]),
    # 33: the owed-row retry is only for a cancel, as before the shared loop
    ("33-owed-row-retry-only-for-a-cancel", SERVICE, [
        ("        if (now.audit_owed)\n            return Step::WriteOwedRowThenRetry;",
         "        if (plan.kind == Kind::Cancel && now.audit_owed)\n            return Step::WriteOwedRowThenRetry;")]),
    # 34: a request that is not owed but still matches the action is not tried again
    ("34-matching-request-not-tried-again", SERVICE, [
        ("        if (guard_may_match(now))\n            return Step::Retry;",
         "        if (false && guard_may_match(now))\n            return Step::Retry;")]),
    # 35: the bound of two changes is raised to four
    ("35-second-miss-is-retried", SERVICE, [
        ("        if (attempt != 0)\n            return Step::Refuse;",
         "        if (attempt > 2)\n            return Step::Refuse;")]),
    # 36 to 38: a request that is being sent is not refused as in flight without an owed row
    ("36-sending-after-a-miss-not-refused-first", SERVICE, [
        ("        if (now.state == RequestState::Sending)\n            return Step::Refuse;", "")]),
    ("37-owed-row-built-for-a-request-being-sent", SERVICE, [
        ("        if (owed->state == RequestState::Sending)\n            return deny(owed->state, owed->attempt_no);", "")]),
    ("38-owed-row-written-at-the-first-read-of-a-request-being-sent", SERVICE, [
        ("    if (head->audit_owed && head->state != RequestState::Sending) {",
         "    if (head->audit_owed) {")]),
    # 39: a cancel or a resolve whose commit fails after the statement matched is answered as a
    # plain failure, not as one whose outcome is unknown (the service then says nothing was changed)
    ("39-transition-lost-commit-answered-as-a-failure", STORE, [
        ('whether the change was made: say so, never\n        // "failed".\n'
         '        fault = Error::OutcomeUnknown;\n',
         'whether the change was made: say so, never\n        // "failed".\n'
         '        (void)0;\n')]),
]


def check_anchors():
    """Read-only: every anchor must occur exactly once in the real file."""
    bad = 0
    for name, target, patches in MUTANTS:
        path = REPO / SRC / target
        text = path.read_text() if path.exists() else None
        for old, _ in patches:
            n = -1 if text is None else text.count(old)
            if n != 1:
                bad += 1
                print(f"{name}: anchor found {n} times in {target}: {old[:70]!r}")
    print("anchors ok" if not bad else f"{bad} anchor(s) wrong")
    return 0 if not bad else 1


def hashes():
    files = [REPO / SRC / "server.cpp"] + sorted((REPO / SRC).glob("outbound_*"))
    files += [REPO / t for t in TESTS]
    return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}


def patch(text, patches, name):
    for old, new in patches:
        if text.count(old) != 1:
            raise ValueError(f"{name}: anchor found {text.count(old)} times: {old[:60]!r}")
        text = text.replace(old, new)
    return text


class Build:
    """The compile and link commands of an existing build directory, retargeted to a copy."""

    def __init__(self, build):
        self.dir = build.resolve()
        db = json.loads((self.dir / "compile_commands.json").read_text())
        root = None
        self.commands = {}
        for entry in db:
            path = Path(os.path.normpath(os.path.join(entry["directory"], entry["file"])))
            if path.name == "server.cpp" and path.parent.name == "src":
                root = path.parents[3]
        if root is None:
            raise RuntimeError("server.cpp is not in compile_commands.json")
        self.root = root
        for entry in db:
            path = Path(os.path.normpath(os.path.join(entry["directory"], entry["file"])))
            if path.is_relative_to(root):
                self.commands.setdefault(path.relative_to(root).as_posix(), entry)
        lines = (self.dir / "build.ninja").read_text().split("\n")
        start = next(i for i, ln in enumerate(lines) if ln.startswith("build tests/yuzu_server_tests:"))
        args = next(ln for ln in lines[start + 1:] if ln.lstrip().startswith("LINK_ARGS"))
        self.link_args = shlex.split(args.split("=", 1)[1])

    def compile(self, rel, tree, out):
        entry = self.commands[rel]
        args = shlex.split(entry["command"])
        if Path(args[0]).name == "ccache":
            args = args[1:]
        cmd, skip = [], False
        for a in args:
            if skip:
                skip = False
            elif a in ("-o", "-MF", "-MQ", "-MT"):
                skip = True
            elif a in ("-c", "-MD", "-MMD", entry["file"]):
                continue
            else:
                # include paths of the copied directories point at the copy
                for d in (SRC, "tests/unit"):
                    a = re.sub(rf"^(-I|-iquote|-isystem)?(\.\./)+{d}(?=$|/)",
                               lambda m: (m.group(1) or "") + str(tree / d), a)
                cmd.append(a)
        cmd += ["-g0", "-c", str(tree / rel), "-o", str(out)]
        done = subprocess.run(cmd, cwd=entry["directory"], capture_output=True, text=True,
                              timeout=1800)
        if done.returncode != 0:
            raise CompileFailed(rel, done.stderr)

    def link(self, objects, out):
        cmd = ["c++", "-o", str(out), *map(str, objects), *self.link_args]
        done = subprocess.run(cmd, cwd=self.dir, capture_output=True, text=True, timeout=1800)
        if done.returncode != 0:
            raise RuntimeError(f"link failed:\n{done.stderr[:3000]}")


class CompileFailed(RuntimeError):
    def __init__(self, rel, stderr):
        super().__init__(f"compile of {rel} failed:\n{stderr[:3000]}")
        self.rel, self.stderr = rel, stderr


class Killed(Exception):
    """The mutant was caught by something other than a counted failing case."""


def build_and_run(build, args, work, name, target, patches, cache):
    """(case count, failed count, skipped count) of the patched copy; raises otherwise. `cache`
    holds the baseline objects, reused for every unit the patch cannot reach."""
    tree = work / name
    shutil.copytree(REPO / SRC, tree / SRC)
    shutil.copytree(REPO / "tests/unit", tree / "tests/unit",
                    ignore=shutil.ignore_patterns("*.cpp"))
    for rel in TESTS:
        shutil.copy(REPO / rel, tree / rel)
    if target:
        path = tree / SRC / target
        path.write_text(patch(path.read_text(), patches, name))
    objects, todo = [], []
    for rel in SOURCES + TESTS:
        reuse = rel in cache and (target is None or (target.endswith(".cpp")
                                                     and Path(rel).name != target))
        out = cache[rel] if reuse else tree / (Path(rel).stem + ".o")
        objects.append(out)
        if not reuse:
            todo.append((rel, out))
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for f in [pool.submit(build.compile, rel, tree, out) for rel, out in todo]:
            try:
                f.result()
            except CompileFailed as e:
                text = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", e.stderr)
                # the failing static_assert may sit in a header that cross-checks the patched
                # one, so take the header named on the `static assertion failed` line itself
                hit = re.search(r"([\w.-]+\.hpp):\d+:\d+: error: static assertion failed", text)
                if target and e.rel in TESTS and hit:
                    raise Killed(f"compile: static_assert in {hit.group(1)}") from e
                raise
    if target is None:
        cache.update(dict(zip(SOURCES + TESTS, objects)))
    exe = tree / "t"
    build.link(objects, exe)
    run = subprocess.run([str(exe), CASE_FILTER], capture_output=True, text=True, timeout=900)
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
    if target and run.returncode < 0 and (re.search(r"^.*FAILED:", out, re.M)
                                          or "it != m_data.m_value.object->end()" in out):
        raise Killed("run, aborted after a failed assertion")
    raise RuntimeError(f"{name}: no usable test summary (rc {run.returncode}):\n{out[-2000:]}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check-anchors", action="store_true")
    ap.add_argument("--baseline-only", action="store_true",
                    help="build and run the unmodified copy only, then stop")
    ap.add_argument("--build", type=Path)
    ap.add_argument("--only", default="")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--report")
    args = ap.parse_args()
    if args.check_anchors:
        return check_anchors()
    if args.build is None:
        ap.error("--build is required")
    if not os.environ.get("YUZU_TEST_POSTGRES_DSN"):
        print("YUZU_TEST_POSTGRES_DSN is not set: the store mutants would survive by skipping")
        return 2
    before = hashes()
    selected = [m for m in MUTANTS if args.only in m[0]]
    if not selected and not args.baseline_only:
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
        cases, failed, skipped = build_and_run(build, args, work, "baseline", None, [], cache)
        note(f"baseline: {cases} cases, {failed} failed, {skipped} skipped")
        if failed or skipped or not cases:
            ok = False
        elif args.baseline_only:
            note("BASELINE ONLY: no mutant was run")
        else:
            for name, target, patches in selected:
                try:
                    n, f, _ = build_and_run(build, args, work, name, target, patches, cache)
                    verdict = (f"KILLED (run, {f} cases failed)" if n == cases and f
                               else f"SURVIVED ({n} cases, {f} failed)")
                except Killed as e:
                    verdict = f"KILLED ({e})"
                except (RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
                    verdict = f"ERROR: {e}"
                ok = ok and verdict.startswith("KILLED")
                note(f"{name}: {verdict}")
                shutil.rmtree(work / name, ignore_errors=True)
    if hashes() != before:
        note("ERROR: a real source file changed during the run")
        ok = False
    scope = ("BASELINE ONLY" if args.baseline_only
             else "PARTIAL RUN" if args.only else "ALL MUTANTS KILLED")
    note(scope if ok else "FAILED")
    if args.report:
        Path(args.report).write_text("\n".join(lines) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
