#!/usr/bin/env python3
"""Mutation suite for the outbound connection store and its rules (PR 1.3).

Each mutant is one text patch applied to a COPY of the server sources in a fresh temporary
directory. The sources under test and the connection, store, destination guard, definition,
renderer and injection test files are compiled with the compile commands of an existing build
directory, the runner's own main, and linked against that build's libraries; only those objects
come from the copy. The real files are only ever read: their SHA-256 is checked before and after.
The wiring mutants are judged by the seam gate's check 14 on the patched server.cpp text, not by
a build.

  * The unmodified copy (baseline) must pass, run at least one case and skip none.
  * A mutant is KILLED when the build succeeds, the run reports the baseline's case count and at
    least one case fails. A build failure, a timeout, a crash or a patch whose anchor is not found
    exactly once is an ERROR, never a kill.

The store cases need Postgres: YUZU_TEST_POSTGRES_DSN must be set
(docs/postgres-store-playbook.md step 7).

Not a meson test: it is run by hand, one C++ build at a time:
  nice -n 19 python3 <this file> --build DIR --report FILE

usage: outbound_connection_mutants.py --build DIR [--source DIR] [--only SUBSTR] [--jobs N]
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
    "outbound_connection", "outbound_connection_store", "outbound_request_definition",
    "outbound_render", "outbound_pack"))
TESTS = ("tests/unit/test_runner_main.cpp",) + tuple(f"tests/unit/server/{n}.cpp" for n in (
    "test_outbound_connection", "test_outbound_connection_store", "test_outbound_destination_guard",
    "test_outbound_definition_validate", "test_outbound_render", "test_outbound_injection"))

# name, file, [(old, new)]
MUTANTS = [
    ("01-scheme-not-sealed", "outbound_connection_store.cpp", [
        ("bytes_of(name(spec.auth))", 'bytes_of("")')]),
    ("02-public-tier-loosened", "outbound_destination_guard.hpp", [
        ("return oidc::egress::decision(c, /*allow_private=*/false) == oidc::egress::Verdict::Allow",
         "return oidc::egress::decision(c, /*allow_private=*/true) == oidc::egress::Verdict::Allow"),
        ("if (!legacy_ok || !public_ok || !never_ok)",
         "if (static_cast<void>(public_ok), !legacy_ok || !never_ok)")]),
    ("03-clash-check-removed", "outbound_connection.cpp", [
        ("if (keyed && definition_sends_header(*def, spec.api_key_header))",
         "if (false && keyed && definition_sends_header(*def, spec.api_key_header))")]),
    ("04-api-key-rule-widened-to-definitions", "outbound_request_definition.cpp", [
        ("        if (header_reserved(h.name))\n",
         "        if (header_reserved(h.name) && !connection_header_allowed(h.name))\n")]),
    ("05-destination-change-rule-removed", "outbound_connection_store.cpp", [
        ("if (keep && (moved || !flag_at(old, 0, 6))) {",
         "if (static_cast<void>(moved), keep && !flag_at(old, 0, 6)) {")]),
    ("06-literal-host-check-removed", "outbound_connection.cpp", [
        ("return judged->allowed ? std::nullopt : std::optional{Error::DestinationRefused};",
         "return std::nullopt;")]),
    ("07-numeric-spelling-check-removed", "outbound_connection.cpp", [
        ("if (::yuzu::server::detail::resolver_reads_as_numeric_host(host))",
         "if (false && ::yuzu::server::detail::resolver_reads_as_numeric_host(host))")]),
    ("08-host-not-sealed", "outbound_connection_store.cpp", [
        ("fields{bytes_of(spec.host),", 'fields{bytes_of(""),')]),
    ("09-connection-cap-removed", "outbound_connection_store.cpp", [
        ("if (static_cast<std::size_t>(int_at(count, 0, 0)) >= kMaxConnections) {",
         "if (false) {")]),
    ("10-secret-byte-rule-removed", "outbound_connection.cpp", [
        ("} else if (!user.empty() || !visible_ascii_secret(secret)) {",
         "} else if (!user.empty()) {")]),
    ("12-revision-check-removed", "outbound_connection_store.cpp", [
        ("if (int_at(old, 0, 7) != revision) {", "if (static_cast<void>(revision), false) {")]),
    ("13-header-value-cap-removed", "outbound_connection.cpp", [
        ("header_value_bytes(scheme, user.size(), secret.size()) > kMaxHeaderValueBytes)",
         "(static_cast<void>(&header_value_bytes), false))")]),
    ("14-injector-value-cap-removed", "outbound_credential_injection.hpp", [
        ("if (value.size() > kMaxHeaderValueBytes)",
         "if (false && value.size() > kMaxHeaderValueBytes)")]),
    ("15-kek-lock-not-taken", "outbound_connection_store.cpp", [
        ("::yuzu::server::detail::kek_op_try_shared_xact_lock_sql();", '"SELECT true";')]),
    ("16-lock-answer-ignored", "outbound_connection_store.cpp", [
        ("if (PQntuples(lock.get()) != 1 || !flag_at(lock, 0, 0)) {",
         "if (PQntuples(lock.get()) != 1) {")]),
    ("17-idle-bound-removed", "outbound_connection_store.cpp", [
        ("std::to_string(kIdleInWriteTimeout.count())",
         'std::string{"0"}')]),
    ("18-schema-probe-removed", "outbound_connection_store.cpp", [
        ("if (!schema_readable(lease.get()))", "if (false && !schema_readable(lease.get()))")]),
    ("19-lock-wait-bound-removed", "outbound_connection_store.cpp", [
        ("std::to_string(kLockWaitInWriteTimeout.count())", 'std::string{"600000"}')]),
    ("20-lock-wait-answered-as-db-error", "outbound_connection_store.cpp", [
        ("return state != nullptr && kLockNotAvailable == state;", "return false;")]),
    ("21-looser-setting-kept", "outbound_connection_store.cpp", [
        ("(CASE WHEN s.cur > 0 AND s.cur < s.cap THEN s.cur ELSE s.cap ",
         "(CASE WHEN s.cur > 0 THEN s.cur ELSE s.cap ")]),
    ("22-lock-wait-not-mapped-in-statement-helper", "outbound_connection_store.cpp", [
        ("    if (lock_wait_expired(res)) {\n        spdlog::warn(\"outbound_connection_store: connection {}: gave up",
         "    if (false && lock_wait_expired(res)) {\n        spdlog::warn(\"outbound_connection_store: connection {}: gave up")]),
    ("24-statement-bound-removed", "outbound_connection_store.cpp", [
        ("std::to_string(kStatementInWriteTimeout.count())", 'std::string{"0"}')]),
    ("23-stricter-lock-timeout-replaced", "outbound_connection_store.cpp", [
        ("(CASE WHEN s.cur > 0 AND s.cur < s.cap THEN s.cur ELSE s.cap ",
         "(CASE WHEN s.name <> 'lock_timeout' AND s.cur > 0 AND s.cur < s.cap THEN s.cur ELSE s.cap ")]),
    ("25-quota-group-check-removed", "outbound_connection.cpp", [
        ("if (!spec.quota_group.empty() && !is_identifier(spec.quota_group))",
         "if (false && !spec.quota_group.empty() && !is_identifier(spec.quota_group))")]),
    ("26-quota-group-not-stored-on-create", "outbound_connection_store.cpp", [
        ("spec.api_key_header, blob, spec.quota_group});", "spec.api_key_header, blob, \"\"});")]),
    ("27-quota-group-not-stored-on-update", "outbound_connection_store.cpp", [
        ('keep ? "t" : "f", blob,\n                spec.quota_group});',
         'keep ? "t" : "f", blob,\n                std::string{}});')]),
    ("28-quota-group-not-read", "outbound_connection_store.cpp", [
        ("c.spec.quota_group = text_at(res, row, 13);", "c.spec.quota_group.clear();")]),
    ("29-quota-group-column-unchecked", "outbound_connection_store.cpp", [
        ('"  CHECK (quota_group ~ \'^([a-z][a-z0-9_]{0,63})?$\');"}', '";"}')]),
    ("30-quota-group-column-not-probed", "outbound_connection_store.cpp", [
        ('"credential, paused, revision, created_at, updated_at, quota_group"}',
         '"credential, paused, revision, created_at, updated_at"}')]),
]
WIRING_MUTANTS = [
    ("11-codec-enrolment-removed", "out.push_back(outbound_secret_codec_.get());", ""),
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
    """True when check 14 passes on the real server.cpp and fails on the patched one."""
    spec = importlib.util.spec_from_file_location("gate", REPO / "tests/test_outbound_seam_lexical.py")
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    text = (REPO / SRC / "server.cpp").read_text(encoding="utf-8")
    return not gate.check14(text) and bool(gate.check14(patch(text, [(old, new)], name)))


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
                note(f"{name}: {'KILLED (seam gate check 14)' if killed else 'SURVIVED'}")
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
