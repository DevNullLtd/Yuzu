#!/usr/bin/env python3
"""Mutation suite for the batch submit (outbound_submit_batch.{hpp,cpp}): the shape, the runner and
its audit rows, the answer, the place of an item in the enqueue service's rows, the room check of
several requests in the service and the request store, and the ticket of a batch.

Each mutant is one text patch applied to a COPY of the server sources in a fresh temporary
directory. The sources under test and their test files are compiled with the compile commands of
an existing build directory, the runner's own main, and linked against that build's libraries;
only those objects come from the copy. The runner is given the case filter CASE_FILTER, so the
baseline and every mutant run only the cases that decide a kill; the whole server test binary is
never run. The real files are only ever read: their SHA-256 is checked before and after.

  * The unmodified copy (baseline) must pass, run at least one case and skip none.
  * A mutant is KILLED when the build succeeds, the run reports the baseline's case count and at
    least one case fails. Two other outcomes also count as a kill, and are reported as such: a
    compile failure of a test translation unit whose error is a static assertion in a header the
    compile names, and a run that aborts (negative return code) after printing a failed Catch2
    assertion or the nlohmann json index assertion. Any other build failure, a timeout, a crash
    with no failed assertion in its output or a patch whose anchor is not found exactly once is an
    ERROR, never a kill.

The cases tagged [pg] need Postgres: YUZU_TEST_POSTGRES_DSN must be set
(docs/postgres-store-playbook.md step 7).

Not a meson test: it is run by hand, one C++ build at a time:
  nice -n 19 python3 <this file> --build DIR --report FILE

usage: outbound_submit_batch_mutants.py --build DIR [--only SUBSTR] [--jobs N] [--report FILE]
                                        [--baseline-only] [--check-anchors]
--build is a configured and built meson directory whose source tree is at the commit under test.
Exit 0 only when the baseline passes and every selected mutant is killed.

  --baseline-only   build, link and run the unmodified copy, print its case count, and stop (no
                    mutant). Run it as soon as the suite is written or changed, before a final run.
  --check-anchors   no build and no database: resolve every patch of every mutant against the real
                    files (an anchor that is not found exactly once is an ERROR). Needs no --build.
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
    "outbound_submit_batch", "outbound_enqueue_service", "outbound_request_store",
    "outbound_submit_ticket", "outbound_submit_batch_ticket"))
TESTS = ("tests/unit/test_runner_main.cpp",) + tuple(f"tests/unit/server/{n}.cpp" for n in (
    "test_outbound_submit_batch", "test_outbound_enqueue_service", "test_outbound_request_store",
    "test_outbound_submit_ticket", "test_outbound_submit_batch_ticket"))
# The batch cases of the runner, the service and the store, and those of the ticket.
CASE_FILTER = "[outbound_batch],[outbound_submit_batch_ticket]"

# name, file, [(old, new)]
MUTANTS = [
    # --- the shape
    ("01-item-limit-off-by-one", "outbound_submit_batch.cpp", [
        ("if (items->size() > limits.max_items)", "if (items->size() >= limits.max_items)")]),
    ("02-item-ttl-accepted", "outbound_submit_batch.cpp", [
        ('if (raw.is_object() && (raw.contains("ttl_seconds") || raw.contains("approval_id")))',
         'if (false && raw.is_object() && (raw.contains("ttl_seconds") || raw.contains("approval_id")))')]),
    ("03-approval-id-on-rest", "outbound_submit_batch.cpp", [
        ('(limits.takes_approval_id && key == "approval_id")', 'key == "approval_id"')]),
    ("04-duplicate-check-removed", "outbound_submit_batch.cpp", [
        ("if (!used.emplace(item->connection_id, item->definition_id, item->caller_key).second)",
         "if (false && !used.emplace(item->connection_id, item->definition_id, item->caller_key).second)")]),
    ("05-duplicate-ignores-connection", "outbound_submit_batch.cpp", [
        ("used.emplace(item->connection_id, item->definition_id, item->caller_key)",
         "used.emplace(0, item->definition_id, item->caller_key)")]),
    ("06-duplicate-ignores-definition", "outbound_submit_batch.cpp", [
        ("used.emplace(item->connection_id, item->definition_id, item->caller_key)",
         'used.emplace(item->connection_id, std::string{}, item->caller_key)')]),
    ("07-variable-bytes-cap-off-by-one", "outbound_submit_batch.cpp", [
        ("if (variable_bytes > kBatchMaxVariableBytes)", "if (variable_bytes >= kBatchMaxVariableBytes)")]),
    ("08-variable-bytes-count-values-only", "outbound_submit_batch.cpp", [
        ("variable_bytes += name.size() + value.size();", "variable_bytes += value.size();")]),
    ("09-variable-bytes-cap-removed", "outbound_submit_batch.cpp", [
        ("if (variable_bytes > kBatchMaxVariableBytes)", "if (false && variable_bytes > kBatchMaxVariableBytes)")]),
    ("10-ttl-cap-ignored", "outbound_submit_batch.cpp", [
        ("if (seconds > limits.max_ttl.count())", "if (false && seconds > limits.max_ttl.count())")]),
    # --- the runner: what stops a batch
    ("20-server-fault-does-not-stop", "outbound_submit_batch.cpp", [
        ("        if (refusal.caller_fault) {\n            entry.result = BatchResult::Refused;",
         "        if (true) {\n            entry.result = BatchResult::Refused;")]),
    ("21-own-fault-stops", "outbound_submit_batch.cpp", [
        ("        if (refusal.caller_fault) {\n            entry.result = BatchResult::Refused;",
         "        if (false) {\n            entry.result = BatchResult::Refused;")]),
    ("22-stop-hint-dropped", "outbound_submit_batch.cpp", [
        ("stop_from(i, refusal.reason, hint_ms(refusal));", "stop_from(i, refusal.reason, -1);")]),
    ("23-lost-commit-not-unknown", "outbound_submit_batch.cpp", [
        ("if (error == RequestError::OutcomeUnknown) {", "if (false) {")]),
    ("24-throw-not-a-lost-commit", "outbound_submit_batch.cpp", [
        ("std::unexpected(RequestError::OutcomeUnknown);\n        try {",
         "std::unexpected(RequestError::Unavailable);\n        try {")]),
    ("25-first-item-fault-not-the-call", "outbound_submit_batch.cpp", [
        ("        if (i == 0)\n            out.call_error = error;", "")]),
    ("26-later-item-fault-is-the-call", "outbound_submit_batch.cpp", [
        ("        if (i == 0)\n            out.call_error = error;", "        out.call_error = error;")]),
    ("27-time-limit-removed", "outbound_submit_batch.cpp", [
        ("if (!now || *now - *start >= kBatchTimeLimit) {", "if (!now) {")]),
    ("28-time-limit-off-by-one", "outbound_submit_batch.cpp", [
        ("*now - *start >= kBatchTimeLimit", "*now - *start > kBatchTimeLimit")]),
    ("29-clock-checked-before-first-item", "outbound_submit_batch.cpp", [
        ("        if (i > 0) {\n            const auto now = clock();", "        if (true) {\n            const auto now = clock();")]),
    ("30-ordering-hold-removed", "outbound_submit_batch.cpp", [
        ("if (item.ordering_key && held.contains(hold_key)) {", "if (false && item.ordering_key && held.contains(hold_key)) {")]),
    ("31-ordering-hold-ignores-connection", "outbound_submit_batch.cpp", [
        ("hold_key{item.connection_id,", "hold_key{0,")]),
    ("32-ordering-hold-ignores-key", "outbound_submit_batch.cpp", [
        ("                                                            item.ordering_key.value_or(\"\")};",
         "                                                            std::string{\"k\"}};")]),
    ("33-existing-does-not-count-as-queued", "outbound_submit_batch.cpp", [
        ("            entry.state = answer->state;\n",
         "            entry.state = answer->state;\n            if (answer->existing && item.ordering_key)\n                held.insert(hold_key);\n")]),
    # --- the runner: what each item is handed
    ("40-place-counted-from-zero", "outbound_submit_batch.cpp", [
        ('std::to_string(i + 1) + "/" + std::to_string(total)', 'std::to_string(i) + "/" + std::to_string(total)')]),
    ("41-approval-id-not-passed", "outbound_submit_batch.cpp", [
        ("        request.approval_id = batch.approval_id;\n", "")]),
    ("42-lifetime-not-passed", "outbound_submit_batch.cpp", [
        ("caller.token_id, ttl);", "caller.token_id, std::chrono::seconds{1});")]),
    ("43-surface-not-passed", "outbound_submit_batch.cpp", [
        ("        request.surface = caller.surface;\n", "")]),
    ("44-attribution-not-passed", "outbound_submit_batch.cpp", [
        ("        request.attribution = caller.attribution;\n", "")]),
    # --- the rows of the call
    ("50-first-row-failure-ignored", "outbound_submit_batch.cpp", [
        ('if (!write("attempted", std::move(opening))) {', 'if (write("attempted", std::move(opening)) && false) {')]),
    ("51-first-row-not-written", "outbound_submit_batch.cpp", [
        ('if (!write("attempted", std::move(opening))) {', 'if (false && !write("attempted", std::move(opening))) {')]),
    ("52-closing-row-dropped", "outbound_submit_batch.cpp", [
        ("const bool closed =\n        write(", "const bool closed = true ||\n        write(")]),
    ("53-closing-row-always-success", "outbound_submit_batch.cpp", [
        ('placed == total ? "success" : "failure"', '"success"')]),
    ("54-closing-row-loss-not-said", "outbound_submit_batch.cpp", [
        ("    out.audit_persisted = out.audit_persisted && closed;\n", "")]),
    ("55-item-row-loss-not-said", "outbound_submit_batch.cpp", [
        ("            out.audit_persisted = out.audit_persisted && answer->audit_persisted;\n", "")]),
    ("56-view-audit-flag-dropped", "outbound_submit_batch.cpp", [
        ('    if (!outcome.audit_persisted)\n        view["audit_persisted"] = false;\n', "")]),
    ("57-token-not-sanitised-in-row", "outbound_submit_batch.cpp", [
        ('opening += " token=" + audit_token(caller.token_id);', 'opening += " token=" + caller.token_id;')]),
    # --- the enqueue service
    ("60-item-place-not-in-rows", "outbound_enqueue_service.cpp", [
        ('    if (!request.batch_item.empty())\n        base_detail += " item=" + audit_token(request.batch_item);\n', "")]),
    ("61-item-place-not-sanitised", "outbound_enqueue_service.cpp", [
        ('" item=" + audit_token(request.batch_item)', '" item=" + request.batch_item')]),
    ("62-dry-run-asks-for-no-room", "outbound_enqueue_service.cpp", [
        ("backend_.has_room(request.submitter, prepared->body_bytes, 1)",
         "backend_.has_room(request.submitter, prepared->body_bytes, 0)")]),
    ("63-room-for-count-dropped", "outbound_enqueue_service.cpp", [
        ("return backend_.has_room(submitter, body_bytes, requests);", "return backend_.has_room(submitter, body_bytes, 1);")]),
    ("64-room-for-submitter-unchecked", "outbound_enqueue_service.cpp", [
        ("    if (!submitter_ok(std::string{submitter}))\n        return std::unexpected(RequestError::BadSubmitter);\n", "")]),
    ("65-batch-row-principal-not-made-safe", "outbound_enqueue_service.cpp", [
        ("    safe.principal = audit_principal_text(row.principal);", "    safe.principal = row.principal;")]),
    ("66-batch-row-correlation-not-made-safe", "outbound_enqueue_service.cpp", [
        ("    safe.correlation_id = audit_token(row.correlation_id);", "    safe.correlation_id = row.correlation_id;")]),
    ("67-batch-row-throw-reads-stored", "outbound_enqueue_service.cpp", [
        ('        spdlog::warn("outbound_enqueue_service: the audit sink threw");\n        return false;\n    }\n}\n\nstd::expected<Accepted, RequestError> OutboundEnqueueService::submit(',
         '        spdlog::warn("outbound_enqueue_service: the audit sink threw");\n        return true;\n    }\n}\n\nstd::expected<Accepted, RequestError> OutboundEnqueueService::submit(')]),
    ("68-production-backend-drops-the-count", "outbound_enqueue_service.cpp", [
        ("return requests_.has_room(submitter, body_bytes, requests);", "return requests_.has_room(submitter, body_bytes, 1);")]),
    # --- the request store
    ("70-store-global-count-ignored", "outbound_request_store.cpp", [
        ("if (requests > kMaxQueuedRequests - *queued ||", "if (1 > kMaxQueuedRequests - *queued ||")]),
    ("71-store-submitter-count-ignored", "outbound_request_store.cpp", [
        ("requests > kMaxQueuedPerSubmitter - *mine)", "1 > kMaxQueuedPerSubmitter - *mine)")]),
    ("72-store-byte-cap-off-by-one", "outbound_request_store.cpp", [
        ("body_bytes > kMaxQueuedBytes - *bytes ||", "body_bytes >= kMaxQueuedBytes - *bytes ||")]),
    ("74-store-negative-count-accepted", "outbound_request_store.cpp", [
        ("if (body_bytes < 0 || requests < 0)", "if (body_bytes < 0)")]),
    ("80-ticket-last-item-not-dry-run", "outbound_submit_batch_ticket.cpp", [
        ("for (std::size_t i = 0; i < batch->items.size(); ++i) {",
         "for (std::size_t i = 0; i + 1 < batch->items.size(); ++i) {")]),
    ("81-ticket-room-counts-stored-items", "outbound_submit_batch_ticket.cpp", [
        ("            if (dry->existing) {\n", "            if (dry->existing && ++new_items) {\n")]),
    ("82-ticket-caller-key-unbound", "outbound_submit_batch_ticket.cpp", [
        ("        fields.emplace_back(item.caller_key);\n", "")]),
    ("83-ticket-ordering-key-unbound", "outbound_submit_batch_ticket.cpp", [
        ("fields.emplace_back(item.ordering_key ? std::string_view{*item.ordering_key}",
         "fields.emplace_back(item.ordering_key ? std::string_view{}")]),
    ("84-ticket-lifetime-unbound", "outbound_submit_batch_ticket.cpp", [
        ("kBatchSubjectHeader, count_text, ttl_text}", "kBatchSubjectHeader, count_text}")]),
    ("85-ticket-digest-unbound", "outbound_submit_batch_ticket.cpp", [
        ("        fields.emplace_back(digest_hex[i]);\n", "")]),
    ("86-ticket-all-stored-still-mints", "outbound_submit_batch_ticket.cpp", [
        ("if (new_items == 0)", "if (false)")]),
    ("87-ticket-length-off-by-one", "outbound_submit_batch_ticket.cpp", [
        ("subject->size() > kBatchSubjectMaxBytes", "subject->size() >= kBatchSubjectMaxBytes")]),
    ("88-ticket-length-not-checked", "outbound_submit_batch_ticket.cpp", [
        ("subject->size() > kBatchSubjectMaxBytes", "false")]),
    ("89-ticket-room-refusal-ignored", "outbound_submit_batch_ticket.cpp", [
        ("        if (!room)\n", "        if (false)\n")]),
    ("90-ticket-federated-admitted", "outbound_submit_batch_ticket.cpp", [
        ("if (is_federated_principal(principal)) {", "if (false) {")]),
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
                # one (a mutated step-up table trips the MCP twin table's assert), so take the
                # header named on the `static assertion failed` line itself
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


def check_anchors(selected):
    """Resolve every patch against the real files, with no build and no database. True when every
    anchor is found exactly once and every patch changes its file."""
    ok = True
    for name, target, patches in selected:
        try:
            before = (REPO / SRC / target).read_text(encoding="utf-8")
            if patch(before, patches, name) == before:
                raise ValueError(f"{name}: the patch of {target} changed nothing")
            print(f"{name}: anchors ok ({target})")
        except ValueError as e:
            ok = False
            print(f"{name}: ERROR: {e}")
    print("ANCHORS OK" if ok else "FAILED")
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", type=Path)
    ap.add_argument("--only", default="")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--report")
    ap.add_argument("--baseline-only", action="store_true",
                    help="build and run the unmodified copy only, then stop")
    ap.add_argument("--check-anchors", action="store_true",
                    help="resolve every patch on the real files; no build, no database")
    args = ap.parse_args()
    selected = [m for m in MUTANTS if args.only in m[0]]
    if args.check_anchors:
        return 0 if check_anchors(selected) else 1
    if not args.build:
        ap.error("--build is required (except with --check-anchors)")
    if not os.environ.get("YUZU_TEST_POSTGRES_DSN"):
        print("YUZU_TEST_POSTGRES_DSN is not set: the store mutants would survive by skipping")
        return 2
    before = hashes()
    if not selected:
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
            note("BASELINE ONLY")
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
    scope = "PARTIAL RUN" if args.only else "ALL MUTANTS KILLED"
    note(scope if ok else "FAILED")
    if args.report:
        Path(args.report).write_text("\n".join(lines) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
