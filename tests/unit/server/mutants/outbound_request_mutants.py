#!/usr/bin/env python3
"""Mutation suite for the outbound request store, enqueue service and state table (PR 1.5).

Each mutant is one text patch applied to a COPY of the server sources in a fresh temporary
directory. The sources under test and the request, enqueue service and request store test files
are compiled with the compile commands of an existing build directory, the runner's own main,
and linked against that build's libraries; only those objects come from the copy. The real files are only ever read: their SHA-256 is checked before and after.
The wiring mutants are judged by the seam gate's check 15 on the patched server.cpp text, not by
a build.

  * The unmodified copy (baseline) must pass, run at least one case and skip none.
  * A mutant is KILLED when the build succeeds, the run reports the baseline's case count and at
    least one case fails. A build failure, a timeout, a crash or a patch whose anchor is not found
    exactly once is an ERROR, never a kill.

The store cases need Postgres: YUZU_TEST_POSTGRES_DSN must be set
(docs/postgres-store-playbook.md step 7).

Not a meson test: it is run by hand, one C++ build at a time:
  nice -n 19 python3 <this file> --build DIR --report FILE

usage: outbound_request_mutants.py --build DIR [--source DIR] [--only SUBSTR] [--jobs N]
                                      [--report FILE]
--build is a configured and built meson directory whose source tree is at the commit under test.
Exit 0 only when the baseline passes and every selected mutant is killed.
"""
import argparse
import concurrent.futures
import hashlib
import importlib.util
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
    "outbound_request", "outbound_request_store", "outbound_enqueue_service", "outbound_pack"))
TESTS = ("tests/unit/test_runner_main.cpp",) + tuple(f"tests/unit/server/{n}.cpp" for n in (
    "test_outbound_request", "test_outbound_enqueue_service", "test_outbound_request_store"))

# name, file, [(old, new)]
MUTANTS = [
    ("01-dedup-digest-compare-removed", "outbound_request_store.cpp", [
        ("if (e.payload_digest_hex != payload_hex) {", "if (false) {")]),
    ("02-namespace-drops-the-submitter", "outbound_request.cpp", [
        ("return digest_fields({submitter, connection, definition_id});",
         "return digest_fields({connection, definition_id});")]),
    ("03-cap-check-removed", "outbound_request_store.cpp", [
        ("if (*queued >= kMaxQueuedRequests || *queued_bytes + req.body_bytes > kMaxQueuedBytes ||\n            *queued_mine >= kMaxQueuedPerSubmitter) {",
         "if (false) {")]),
    ("04-cap-outside-the-lock", "outbound_request_store.cpp", [
        ('"SELECT pg_advisory_xact_lock(hashtextextended(\'outbound_request_store:enqueue\', 0))";',
         '"SELECT 1";')]),
    ("05-expire-ignores-state", "outbound_request_store.cpp", [
        ("FROM outbound_request_store.request WHERE state IN ('pending','retry_wait') \"\n        \"AND expires_at <= now()",
         "FROM outbound_request_store.request WHERE true \"\n        \"AND expires_at <= now()"),
        ("AND state IN ('pending','retry_wait') RETURNING id::text", "RETURNING id::text")]),
    ("06-fixed-time-instead-of-now", "outbound_request_store.cpp", [
        ("AND expires_at <= now() ORDER BY", "AND expires_at <= to_timestamp(0) ORDER BY")]),
    ("07-write-bound-row-count-3-to-2", "outbound_request_store.cpp", [
        ("PQntuples(bound.get()) != 3", "PQntuples(bound.get()) != 2")]),
    ("08-attempted-audit-skipped", "outbound_enqueue_service.cpp", [
        ('if (!write("attempted", std::to_string(request.connection_id), std::string{}))',
         'if (false && !write("attempted", std::to_string(request.connection_id), std::string{}))')]),
    ("09-paused-check-removed", "outbound_enqueue_service.cpp", [
        ("if (connection->paused)", "if (false && connection->paused)")]),
    ("10-allowed-check-removed", "outbound_enqueue_service.cpp", [
        ("if (!connection->allows(request.pack, request.definition_id))", "if (false)")]),
    ("11-schema-probe-removed", "outbound_request_store.cpp", [
        ("if (!schema_sound(lease.get()))", "if (false && !schema_sound(lease.get()))")]),
    ("12-pack-digest-not-bound", "outbound_enqueue_service.cpp", [
        ("out.pack->version(), out.pack->digest(),",
         "out.pack->version(), Sha256Digest{},")]),
    ("13-existing-key-refused-when-full", "outbound_request_store.cpp", [
        ("        if (found)\n            return answer_existing(*found);\n",
         "        if (found && false)\n            return answer_existing(*found);\n")]),
    ("14-sending-may-expire", "outbound_request.hpp", [
        ("detail::bit(RequestState::NeedsResolution) | detail::bit(RequestState::Dead)},\n    {RequestState::RetryWait,",
         "detail::bit(RequestState::NeedsResolution) | detail::bit(RequestState::Dead) |\n         detail::bit(RequestState::Expired)},\n    {RequestState::RetryWait,")]),
    ("15-ttl-bound-removed", "outbound_enqueue_service.cpp", [
        ("if (ttl < std::chrono::seconds{1} || ttl > kMaxTtl)", "if (false)")]),
    ("16-caller-key-syntax-removed", "outbound_enqueue_service.cpp", [
        ("if (request.caller_key && !valid_caller_key(*request.caller_key))", "if (false)")]),
    ("17-variables-always-read", "outbound_request_store.cpp", [
        ("(with_variables ? \"encode(variables, 'hex')\" : \"NULL::text\")",
         "(with_variables || true ? \"encode(variables, 'hex')\" : \"NULL::text\")")]),
    ("18-lock-wait-answered-as-db-error", "outbound_request_store.cpp", [
        ("if (sqlstate_is(res, kLockNotAvailable) || sqlstate_is(res, kQueryCanceled)) {",
         "if (false) {")]),
    ("19-lock-wait-bound-removed", "outbound_request_store.cpp", [
        ("std::to_string(kEnqueueLockWait.count())", 'std::string{"600000"}')]),
    ("20-store-error-read-as-no-connection", "outbound_enqueue_service.cpp", [
        ("connection.error() == ConnectionError::NotFound\n                                   ? E::UnknownConnection\n                                   : E::Unavailable",
         "E::UnknownConnection")]),
    ("23-read-degrade-never-counted", "outbound_request_store.cpp", [
        ("metrics->counter(kDegradeMetric, {{\"reason\", reason}}).increment();", "(void)reason;")]),
    ("24-get-query-error-not-counted", "outbound_request_store.cpp", [
        ("failure(res, \"read failed\"));\n        count_degrade(metrics_, kReasonQueryError);",
         "failure(res, \"read failed\"));")]),
    ("25-enqueue-does-not-set-the-submit-flag", "outbound_request_store.cpp", [
        ('"now() + make_interval(secs => $12::double precision), $13, true, $14::text, "',
         '"now() + make_interval(secs => $12::double precision), $13, false, $14::text, "')]),
    ("26-submit-clear-lowers-the-sender-flag", "outbound_request_store.cpp", [
        ('"UPDATE outbound_request_store.request SET submit_audit_owed = false WHERE id = "',
         '"UPDATE outbound_request_store.request SET audit_owed = false WHERE id = "')]),
    ("27-service-never-clears-the-submit-flag", "outbound_enqueue_service.cpp", [
        ("} else if (!outcome->existing) {", "} else if (false) {")]),
    ("28-service-clears-the-flag-of-an-existing-request", "outbound_enqueue_service.cpp", [
        ("} else if (!outcome->existing) {", "} else {")]),
    ("29-due-age-drops-retry-wait", "outbound_request_store.cpp", [
        ("\"FROM outbound_request_store.request WHERE state IN ('pending','retry_wait') \"\n        \"AND next_attempt_at <= now() AND expires_at > now()\"",
         "\"FROM outbound_request_store.request WHERE state IN ('pending') \"\n        \"AND next_attempt_at <= now() AND expires_at > now()\"")]),
    ("30-due-age-counts-work-dated-ahead", "outbound_request_store.cpp", [
        ("\"AND next_attempt_at <= now() AND expires_at > now()\",",
         "\"AND next_attempt_at >= now() AND expires_at > now()\",")]),
    ("31-due-age-counts-expired-work", "outbound_request_store.cpp", [
        ("\"AND next_attempt_at <= now() AND expires_at > now()\",",
         "\"AND next_attempt_at <= now()\",")]),
    ("32-due-age-reads-the-newest-due-row", "outbound_request_store.cpp", [
        ("now() - min(next_attempt_at))))::bigint", "now() - max(next_attempt_at))))::bigint")]),
]
WIRING_MUTANTS = [
    ("21-request-store-not-reset-before-connection-store",
     "        outbound_request_store_.reset();\n        // The mismatch sink captures this and the audit throttle: cleared with the store still\n        // alive, as the codec hook is below.\n        if (outbound_connection_store_)\n            outbound_connection_store_->set_binding_mismatch_sink({});\n        outbound_connection_store_.reset();",
     "        // The mismatch sink captures this and the audit throttle: cleared with the store still\n        // alive, as the codec hook is below.\n        if (outbound_connection_store_)\n            outbound_connection_store_->set_binding_mismatch_sink({});\n        outbound_connection_store_.reset();\n        outbound_request_store_.reset();"),
    ("22-service-reset-after-request-store",
     "        outbound_enqueue_service_.reset();\n        outbound_submit_backend_.reset();\n        outbound_request_store_.reset();",
     "        outbound_request_store_.reset();\n        outbound_enqueue_service_.reset();\n        outbound_submit_backend_.reset();"),
]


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
            raise RuntimeError(f"compile of {rel} failed:\n{done.stderr[:3000]}")

    def link(self, objects, out):
        cmd = ["c++", "-o", str(out), *map(str, objects), *self.link_args]
        done = subprocess.run(cmd, cwd=self.dir, capture_output=True, text=True, timeout=1800)
        if done.returncode != 0:
            raise RuntimeError(f"link failed:\n{done.stderr[:3000]}")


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
            f.result()
    if target is None:
        cache.update(dict(zip(SOURCES + TESTS, objects)))
    exe = tree / "t"
    build.link(objects, exe)
    run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=900)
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


def wiring_mutant(name, old, new):
    """True when check 15 passes on the real server.cpp and fails on the patched one."""
    spec = importlib.util.spec_from_file_location("gate", REPO / "tests/test_outbound_seam_lexical.py")
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    text = (REPO / SRC / "server.cpp").read_text(encoding="utf-8")
    return not gate.check15(text) and bool(gate.check15(patch(text, [(old, new)], name)))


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
    wiring = [m for m in WIRING_MUTANTS if args.only in m[0]]
    if not selected and not wiring:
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
        else:
            for name, target, patches in selected:
                try:
                    n, f, _ = build_and_run(build, args, work, name, target, patches, cache)
                    verdict = (f"KILLED (run, {f} cases failed)" if n == cases and f
                               else f"SURVIVED ({n} cases, {f} failed)")
                except (RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
                    verdict = f"ERROR: {e}"
                ok = ok and verdict.startswith("KILLED")
                note(f"{name}: {verdict}")
                shutil.rmtree(work / name, ignore_errors=True)
            for name, old, new in wiring:
                killed = wiring_mutant(name, old, new)
                ok = ok and killed
                note(f"{name}: {'KILLED (seam gate check 15)' if killed else 'SURVIVED'}")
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
