#!/usr/bin/env python3
"""Mutation suite for outbound connection administration (PR 1.4).

It also covers the credential routes (stage, promote, discard): the numbers each reply and each
success row carry, the `error.reason` token of every refusal, and the fixed refusal for a current
credential that cannot be used.

Each mutant is one text patch applied to a COPY of the server sources in a fresh temporary
directory. The sources under test and the administration, REST, MCP, step-up, topology floor test
files are compiled with the compile commands of an existing build directory, the runner's own
main, and linked against that build's libraries; only those objects come from the copy. The real
files are only ever read: their SHA-256 is checked before and after.

  * The unmodified copy (baseline) must pass, run at least one case and skip none.
  * A mutant is KILLED when the build succeeds, the run reports the baseline's case count and at
    least one case fails. A build failure, a timeout, a crash or a patch whose anchor is not found
    exactly once is an ERROR, never a kill.

The REST and leak cases need Postgres: YUZU_TEST_POSTGRES_DSN must be set
(docs/postgres-store-playbook.md step 7).

Not a meson test: it is run by hand, one C++ build at a time:
  nice -n 19 python3 <this file> --build DIR --report FILE

usage: outbound_connection_admin_mutants.py --build DIR [--only SUBSTR] [--jobs N] [--report FILE]
--build is a configured and built meson directory whose source tree is at the commit under test.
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
    "outbound_connection_admin", "outbound_connection_routes"))
TESTS = ("tests/unit/test_runner_main.cpp",) + tuple(f"tests/unit/server/{n}.cpp" for n in (
    "test_outbound_connection_admin", "test_outbound_connection_routes",
    "test_mcp_tools_outbound", "test_step_up_policy", "test_authz_topology_floor"))

# name, file, [(old, new)]
MUTANTS = [
    ("01-attempted-audit-skipped", "audited_write.hpp", [
        ('    if (emit_behavioral_audit(audit_fn, req, res, action, "attempted",',
         '    if (true || emit_behavioral_audit(audit_fn, req, res, action, "attempted",')]),
    ("02-step-up-row-removed", "step_up_policy.hpp", [
        ('    {"DELETE", R"(/api/v1/outbound/connections/([0-9]+))",                       '
         'StepUpClass::kRequired, step_up_detail::kNoReason, '
         '"DELETE /api/v1/outbound/connections/{id}"},\n', "")]),
    ("03-floor-entry-removed", "authz_topology_floor.hpp", [
        ('    {"OutboundConnection", "Read"},\n', "")]),
    ("04-destination-tier-loosened", "outbound_connection_admin.cpp", [
        ("DestinationPolicy::public_only()", "DestinationPolicy::legacy_delivery()")]),
    ("05-path-prefix-in-projection", "outbound_connection_admin.cpp", [
        ('{"origin", "https://" + host_port_of(c.spec)},',
         '{"origin", "https://" + host_port_of(c.spec) + c.spec.path_prefix},')]),
    ("06-body-in-audit-detail", "outbound_connection_routes.cpp", [
        ('"new", detail_text))', '"new", detail_text + req.body))')]),
    ("07-mcp-tier-refusal-removed", "outbound_connection_routes.cpp", [
        ("if (detail::deny_mcp_token_session(", "if (false && detail::deny_mcp_token_session(")]),
    ("08-host-change-not-checked", "outbound_connection_routes.cpp", [
        ("const bool host_moved = body->spec.host != current->spec.host;",
         "const bool host_moved = false && body->spec.host != current->spec.host;")]),
    ("09-create-host-not-checked", "outbound_connection_routes.cpp", [
        ('if (!body || !host_admitted(req, res, kCreate, "new", body->spec))',
         'if (!body || (false && !host_admitted(req, res, kCreate, "new", body->spec)))')]),
    ("10-delete-asks-write", "outbound_connection_routes.cpp", [
        ('constexpr Action kDelete{"outbound.connection.delete", "Delete"};',
         'constexpr Action kDelete{"outbound.connection.delete", "Write"};')]),
    ("11-lost-row-not-reported", "outbound_connection_routes.cpp", [
        ('data["audit_persisted"] = false;', "static_cast<void>(data);")]),
    ("12-unknown-field-accepted", "outbound_connection_admin.cpp", [
        ('            !(replace && key == "revision"))\n'
         '            return refuse("the body holds an unknown field");',
         '            !(replace && key == "revision"))\n            continue;')]),
    ("13-added-and-removed-swapped", "outbound_connection_admin.cpp", [
        ('" added=" + difference(spec.allowed, before->allowed)',
         '" added=" + difference(before->allowed, spec.allowed)')]),
    ("14-quota-group-not-read", "outbound_connection_admin.cpp", [
        ("spec.quota_group = *group;", "static_cast<void>(group);")]),
    ("15-quota-group-key-refused", "outbound_connection_admin.cpp", [
        ('key != "credential" && key != "quota_group" && ', 'key != "credential" && ')]),
    ("16-quota-group-not-in-view", "outbound_connection_admin.cpp", [
        ('              {"quota_group", c.spec.quota_group},\n              {"has_credential"',
         '              {"has_credential"')]),
    ("17-quota-group-not-in-projection", "outbound_connection_admin.cpp", [
        ('                {"quota_group", c.spec.quota_group},\n                {"allowed_definitions"',
         '                {"allowed_definitions"')]),
    ("18-quota-group-not-in-audit-detail", "outbound_connection_admin.cpp", [
        ("audit_token(spec.quota_group)", "std::string{}")]),
    ("19-quota-group-audit-text-unneutralised", "outbound_connection_admin.cpp", [
        ("audit_token(spec.quota_group)", "spec.quota_group")]),
    # The next credential: stage, promote and discard.
    ("20-promote-compares-the-routes-own-read", "outbound_connection_routes.cpp", [
        ("return deps_.store->promote(current->id, parsed->revision, parsed->next_revision);",
         "return deps_.store->promote(current->id, current->revision, current->next_revision);")]),
    ("21-stage-compares-the-routes-own-read", "outbound_connection_routes.cpp", [
        ("return deps_.store->stage(current->id, parsed->revision, parsed->next_revision,",
         "return deps_.store->stage(current->id, current->revision, current->next_revision,")]),
    ("22-discard-compares-the-routes-own-read", "outbound_connection_routes.cpp", [
        ("return deps_.store->discard(current->id, parsed->next_revision);",
         "return deps_.store->discard(current->id, current->next_revision);")]),
    ("23-staged-drop-not-noted", "outbound_connection_routes.cpp", [
        ("done->staged_dropped ?", "false && done->staged_dropped ?")]),
    ("24-promote-step-up-row-removed", "step_up_policy.hpp", [
        ('    {"POST",   R"(/api/v1/outbound/connections/([0-9]+)/credential/promote)",    '
         'StepUpClass::kRequired, step_up_detail::kNoReason, '
         '"POST /api/v1/outbound/connections/{id}/credential/promote"},\n', "")]),
    ("25-next-revision-not-in-view", "outbound_connection_admin.cpp", [
        ('              {"next_revision", c.next_revision},\n', "")]),
    ("26-unusable-staged-credential-is-a-caller-fault", "outbound_connection_admin.cpp", [
        ('"credential again or discard it",\n                false, false};',
         '"credential again or discard it",\n                false, true};')]),
    ("27-discard-body-takes-a-revision", "outbound_connection_admin.cpp", [
        ('!(has_revision && key == "revision")', '!(key == "revision")')]),
    ("28-negative-next-revision-accepted", "outbound_connection_admin.cpp", [
        ("    if (v < 0)\n", "    if (v < -1)\n")]),
    ("29-stage-credential-key-refused", "outbound_connection_admin.cpp", [
        ('!(stage && key == "credential")', "false")]),
    # The reply and the rows of a stage, promote and discard, and the token of every refusal.
    # "a stage answers with the numbers it committed, whatever another write does before the
    # connection is read back" (the case that holds a competing write between commit and read)
    ("30-reply-ignores-a-moved-revision", "outbound_connection_routes.cpp", [
        ("now->revision == numbers.revision && ", "")]),
    # same case (another caller stages)
    ("31-reply-ignores-a-moved-next-revision", "outbound_connection_routes.cpp", [
        (" && now->next_revision == numbers.next_revision", "")]),
    # same case (the read back fails: the two numbers in the reply are the committed ones)
    ("32-minimal-reply-swaps-the-numbers", "outbound_connection_routes.cpp", [
        ('{"revision", numbers.revision}, {"next_revision", numbers.next_revision}}',
         '{"revision", numbers.next_revision}, {"next_revision", numbers.revision}}')]),
    # "a credential is staged, replaced, promoted and discarded" (the success rows end with the
    # numbers) and the admin case of the same detail
    ("33-success-row-without-the-numbers", "outbound_connection_routes.cpp", [
        ("ob::credential_success_detail(detail_text, *done)", "detail_text")]),
    ("34-success-detail-swaps-the-numbers", "outbound_connection_admin.cpp", [
        ('" new_next_revision=" + std::to_string(numbers.next_revision)',
         '" new_next_revision=" + std::to_string(numbers.revision)')]),
    # "a stage is judged against the stored scheme": 400 and one denied row, with stale numbers too
    ("35-stage-credential-not-judged-by-the-route", "outbound_connection_routes.cpp", [
        ("if (const auto fault = ob::validate_credential(current->spec, credential)) {",
         "if (const std::optional<ob::ConnectionError> fault = std::nullopt) {")]),
    # error.reason on every refusal (the cases that read it)
    ("36-error-reason-not-set", "outbound_connection_routes.cpp", [
        ("    opts.reason = reason;\n", "")]),
    ("37-refusal-does-not-pass-its-token", "outbound_connection_routes.cpp", [
        ("rest_error(res, status, message, retryable, remediation, reason);",
         "rest_error(res, status, message, retryable, remediation);")]),
    ("38-credential-body-413-without-reason", "outbound_connection_routes.cpp", [
        ('"request body too large", false, {}, "body_too_large");\n            return;\n',
         '"request body too large");\n            return;\n')]),
    ("39-connection-body-413-without-reason", "outbound_connection_routes.cpp", [
        ('"request body too large", false, {}, "body_too_large");\n            return std::nullopt;',
         '"request body too large");\n            return std::nullopt;')]),
    # "refusal_of: an unusable current credential is a fixed 409 that stages nothing"
    ("40-unusable-current-credential-is-a-caller-fault", "outbound_connection_admin.cpp", [
        ('"its credential",\n                false, false};', '"its credential",\n                false, true};')]),
    ("41-unusable-current-credential-is-retryable", "outbound_connection_admin.cpp", [
        ('"its credential",\n                false, false};', '"its credential",\n                true, false};')]),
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
