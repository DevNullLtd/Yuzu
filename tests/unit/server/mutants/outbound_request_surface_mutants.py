#!/usr/bin/env python3
"""Mutation suite for the outbound request submit and read surfaces (PR 1.8).

Each mutant is one text patch applied to a COPY of the server sources in a fresh temporary
directory. The sources under test and the route, authority, sender, MCP tool, policy, step-up,
topology floor test files are compiled with the compile commands of an existing build
directory, the runner's own main, and linked against that build's libraries; only those objects
come from the copy. The runner is given the case filter CASE_FILTER, so the baseline and every
mutant run only the cases that decide a kill; the whole server test binary is never run. The
real files are only ever read: their SHA-256 is checked before and after.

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

The outbound request submit ticket cases (mutant 10) need Postgres: YUZU_TEST_POSTGRES_DSN must
be set (docs/postgres-store-playbook.md step 7).

Not a meson test: it is run by hand, one C++ build at a time:
  nice -n 19 python3 <this file> --build DIR --report FILE

usage: outbound_request_surface_mutants.py --build DIR [--only SUBSTR] [--jobs N] [--report FILE]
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
    "outbound_request_routes", "outbound_submitter_authority", "outbound_sender",
    "mcp_tools_outbound"))
TESTS = ("tests/unit/test_runner_main.cpp",) + tuple(f"tests/unit/server/{n}.cpp" for n in (
    "test_outbound_request_routes", "test_outbound_submitter_authority", "test_outbound_sender",
    "test_mcp_tools_outbound", "test_mcp_step_up_policy", "test_step_up_policy",
    "test_authz_topology_floor"))
# Every case that is not Postgres-backed, plus the Postgres-backed outbound request cases (the
# submit ticket cases that kill mutant 10); the rest of the Postgres cases are not needed here.
CASE_FILTER = "~[pg],[outbound_request]"

# The supervised tier's one rule in mcp_policy.hpp: a ticket for every pair that is not a Read and not
# exempt. The pair mutants make one pair exempt.
SUPERVISED_RULE = ("        if (operation == \"Read\") return false;\n"
                   "        return !approval_exempt_pair(securable_type, operation);")

# name, file, [(old, new)]
MUTANTS = [
    ("01-route-skips-permission", "outbound_request_routes.cpp", [
        ('if (!deps_.perm_fn(req, res, kTargetType, "Execute")) {',
         'if (false && !deps_.perm_fn(req, res, kTargetType, "Execute")) {')]),
    ("02-submit-asks-read-not-execute", "outbound_request_routes.cpp", [
        ('if (!deps_.perm_fn(req, res, kTargetType, "Execute")) {',
         'if (!deps_.perm_fn(req, res, kTargetType, "Read")) {')]),
    ("03-variables-added-to-view", "outbound_request_routes.cpp", [
        ('    v["audit_pending"] = r.audit_owed;\n',
         '    v["audit_pending"] = r.audit_owed;\n    v["variables"] = r.variables.value_or("");\n')]),
    ("04-attempt-token-added-to-view", "outbound_request_routes.cpp", [
        ('    v["audit_pending"] = r.audit_owed;\n',
         '    v["audit_pending"] = r.audit_owed;\n    v["attempt_token"] = r.attempt_token.value_or("");\n')]),
    ("05-step-up-row-removed", "step_up_policy.hpp", [
        ('    {"POST",   R"(/api/v1/outbound/requests)",                                   '
         'StepUpClass::kRequired, step_up_detail::kNoReason, "POST /api/v1/outbound/requests"},\n',
         "")]),
    ("06-supervised-pair-removed", "mcp_policy.hpp", [
        (SUPERVISED_RULE,
         '        if (operation == "Read") return false;\n'
         '        if (securable_type == "OutboundRequest" && operation == "Execute") return false;\n'
         '        return !approval_exempt_pair(securable_type, operation);')]),
    ("07-operator-tier-allowed", "mcp_policy.hpp", [
        ('    if (mcp_tier == "operator") {\n        if (operation == "Read") return true;\n',
         '    if (mcp_tier == "operator") {\n        if (operation == "Read") return true;\n'
         '        if (securable_type == "OutboundRequest" && operation == "Execute") return true;\n')]),
    ("08-service-token-allowed", "mcp_tools_outbound.cpp", [
        ('ServiceScopeClass::denied, ToolEffect::Destructive, false, "Submit outbound request"',
         'ServiceScopeClass::global_safe, ToolEffect::Destructive, false, "Submit outbound request"')]),
    ("09-rest-retry-after-ms-dropped", "outbound_request_routes.cpp", [
        ("        opts.retry_after_ms = ob::retry_after_ms_of(retry_seconds);\n", "")]),
    ("10-mcp-retry-after-ms-dropped", "mcp_tools_outbound.cpp", [
        ("                             /*retry_after_ms=*/retry_ms, {}, audit_ok));",
         "                             /*retry_after_ms=*/-1, {}, audit_ok));")]),
    ("11-administrator-check-replaces-execute", "outbound_submitter_authority.cpp", [
        ("        if (!reads.holds_execute)\n            return AuthorityVerdict::Unknown;\n"
         "        granted = reads.holds_execute(username);",
         "        if (!reads.holds_local_admin_role)\n            return AuthorityVerdict::Unknown;\n"
         "        granted = reads.holds_local_admin_role(username);")]),
    ("12-unknown-key-accepted", "outbound_request_routes.cpp", [
        ('return fault("the body holds an unknown field");', "continue;")]),
    ("13-federated-predicate-removed", "outbound_submit_common.hpp", [
        ("return principal.find(':') != std::string_view::npos;", "return false;")]),
    ("14-sender-sends-federated-submitter", "outbound_sender.cpp", [
        ("if (is_federated_principal(rec_.submitter)) {",
         "if (false && is_federated_principal(rec_.submitter)) {")]),
    ("15-store-fault-not-held", "outbound_submitter_authority.cpp", [
        ("    if (!granted)\n        return AuthorityVerdict::Unknown;\n",
         "    if (!granted)\n        return AuthorityVerdict::Permitted;\n")]),
    ("16-topology-floor-entry-removed", "authz_topology_floor.hpp", [
        ('    {"OutboundRequest", "Read"},\n', "")]),
    ("17-ordering-key-without-caller-key-accepted", "outbound_request_routes.cpp", [
        ("if (out.ordering_key && !out.caller_key)",
         "if (false && out.ordering_key && !out.caller_key)")]),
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
