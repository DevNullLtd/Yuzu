#!/usr/bin/env python3
"""Mutation suite for the test of a staged OAuth credential: the limiter and the run of
outbound_credential_trial.cpp.

Each mutant is one text patch applied to a COPY of the server sources in a fresh temporary
directory. The trial module and its unit test file, with the fake vendor fixture, are compiled
with the compile commands of an existing build directory, the runner's own main, and linked
against that build's libraries; only those objects come from the copy (the token module, the
connection rules and the transport come from the build's libraries, so the build must be at the
commit under test). The real files are only ever read: their SHA-256 is checked before and after
the run.

  * The unmodified copy (baseline) must pass, run at least one case and skip none.
  * A mutant is KILLED when the build succeeds, the run reports the baseline's case count and at
    least one case fails. A build failure, a timeout, a crash or a patch whose anchor is not found
    exactly once is an ERROR, never a kill.
  * No test of this unit needs Postgres.

Not a meson test: it is run by hand, one C++ build at a time:
  nice -n 19 python3 <this file> --build DIR --report FILE

usage: outbound_credential_trial_mutants.py --build DIR [--only SUBSTR] [--jobs N] [--report FILE]
                                            [--baseline-only] [--check-anchors]
--build is a configured and built meson directory whose source tree is at the commit under test.
Exit 0 only when the baseline passes and every selected mutant is killed.

  --baseline-only   build, link and run the unmodified copy, print its case count, and stop (no
                    mutant). Run it as soon as the suite is changed, before a final run.
  --check-anchors   no build: apply every patch to the real file in memory (an anchor that is not
                    found exactly once is an ERROR). Needs no --build.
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
SOURCES = (f"{SRC}/outbound_credential_trial.cpp",)
TESTS = ("tests/unit/test_runner_main.cpp",) + tuple(f"tests/unit/server/{n}.cpp" for n in (
    "fake_vendor/fake_vendor", "test_outbound_credential_trial"))

# name, [(old, new)], all patches of outbound_credential_trial.cpp. Every anchor must occur exactly
# once.
MUTANTS = [

    # -- the limiter: pruning and the interval
    ("01-prune-never-erases", [
        ("        if (!s.running && over)\n            it = slots_.erase(it);",
         "        if (false)\n            it = slots_.erase(it);")]),
    ("02-prune-erases-a-running-slot", [
        ("        if (!s.running && over)\n            it = slots_.erase(it);",
         "        if (over)\n            it = slots_.erase(it);")]),
    ("03-interval-edge-off-by-one", [
        ("now - *s.called_at >= kTrialInterval", "now - *s.called_at > kTrialInterval")]),
    ("04-interval-halved", [
        ("now - *s.called_at >= kTrialInterval", "now - *s.called_at >= kTrialInterval / 2")]),
    ("05-retry-hint-floored", [
        ("std::chrono::ceil<std::chrono::milliseconds>(left)",
         "std::chrono::floor<std::chrono::milliseconds>(left)")]),
    ("06-retry-hint-unbounded", [
        ("std::chrono::duration_cast<std::chrono::milliseconds>(kTrialInterval));",
         "std::chrono::milliseconds{3600000});")]),
    ("07-running-retry-hint-zero", [
        ("std::chrono::milliseconds retry =\n            std::chrono::duration_cast<std::chrono::milliseconds>(kTrialBusyRetry);",
         "std::chrono::milliseconds retry{0};")]),
    # -- the limiter: admission
    ("08-same-connection-check-removed", [
        ("    if (const auto it = slots_.find(id); it != slots_.end()) {\n        const Slot& s = it->second;\n        std::chrono::milliseconds retry",
         "    if (const auto it = slots_.find(id); false && it != slots_.end()) {\n        const Slot& s = it->second;\n        std::chrono::milliseconds retry")]),
    ("09-concurrent-cap-removed", [
        ("if (running_ >= kMaxConcurrentTrials) {", "if (false) {")]),
    ("10-concurrent-cap-off-by-one", [
        ("if (running_ >= kMaxConcurrentTrials) {", "if (running_ > kMaxConcurrentTrials) {")]),
    ("11-busy-checked-before-same-connection", [
        ("    if (const auto it = slots_.find(id); it != slots_.end()) {\n        const Slot& s = it->second;\n        std::chrono::milliseconds retry",
         "    if (running_ >= kMaxConcurrentTrials)\n        return std::unexpected(TrialDenied{ConnectionError::TestBusy, ms_busy()});\n    if (const auto it = slots_.find(id); it != slots_.end()) {\n        const Slot& s = it->second;\n        std::chrono::milliseconds retry"),
        ("void log_finished(std::int64_t id, std::string_view result) noexcept {",
         "[[nodiscard]] std::chrono::milliseconds ms_busy() {\n    return std::chrono::duration_cast<std::chrono::milliseconds>(kTrialBusyRetry);\n}\n\nvoid log_finished(std::int64_t id, std::string_view result) noexcept {")]),
    ("12-busy-reported-as-too-soon", [
        ("TrialDenied{ConnectionError::TestBusy,", "TrialDenied{ConnectionError::TestTooSoon,")]),
    ("13-too-soon-reported-as-busy", [
        ("TrialDenied{ConnectionError::TestTooSoon, retry}", "TrialDenied{ConnectionError::TestBusy, retry}")]),
    ("14-place-not-counted", [
        ("    ++running_;\n    return Permit{*this, id};", "    return Permit{*this, id};")]),
    ("15-stopping-admits", [
        ("    if (cfg_.stopping && cfg_.stopping())\n        return std::unexpected(TrialDenied{",
         "    if (false)\n        return std::unexpected(TrialDenied{")]),
    ("16-minute-used-at-admit", [
        ("    it->second.running = true;\n    ++running_;",
         "    it->second.running = true;\n    it->second.called_at = now;\n    ++running_;")]),
    # -- the permit
    ("17-permit-never-gives-back", [
        ("    if (trial_ != nullptr)\n        trial_->release(id_);", "    if (false)\n        trial_->release(id_);")]),
    # Not "the moved-from permit keeps its pointer": admit() builds its Permit under the limiter's
    # lock, the move leaves a source that still gives back, and its destructor then takes the same
    # lock (a self-deadlock, a timeout and not a failed case).
    ("18-moved-to-permit-never-gives-back", [
        ("trial_(std::exchange(other.trial_, nullptr))",
         "trial_((static_cast<void>(std::exchange(other.trial_, nullptr)), nullptr))")]),
    ("19-release-keeps-the-count", [
        ("    if (running_ > 0)\n        --running_;", "")]),
    # Not a mutant of the `running` test in release(): a permit is released once, and its slot is
    # running until then (prune never drops a running slot), so that test cannot be reached.
    ("20-release-erases-a-used-slot", [
        ("    if (!it->second.called_at.has_value())\n        slots_.erase(it);",
         "    slots_.erase(it);")]),
    # -- the run
    ("21-permit-of-another-trial-runs", [
        ("if (held.trial_ != this || !cfg_.open || !cfg_.transport)", "if (!cfg_.open || !cfg_.transport)")]),
    ("22-no-stop-check-before-open", [
        ("    if (cfg_.stopping && cfg_.stopping())\n        return std::unexpected(ConnectionError::StoreUnavailable);\n\n    // No lock",
         "    // No lock")]),
    ("23-no-stop-check-before-call", [
        ("    if (cfg_.stopping && cfg_.stopping())\n        return std::unexpected(ConnectionError::StoreUnavailable);\n\n    {\n        // The start",
         "    {\n        // The start")]),
    ("24-open-numbers-swapped", [
        ("cfg_.open(id, revision, next_revision)", "cfg_.open(id, next_revision, revision)")]),
    ("25-open-error-replaced", [
        ("        return std::unexpected(next.error());", "        return std::unexpected(ConnectionError::DbError);")]),
    ("26-call-start-not-recorded", [
        ("        it->second.called_at = started;", "        static_cast<void>(started);")]),
    ("27-call-start-taken-before-the-open", [
        ("        it->second.called_at = started;",
         "        it->second.called_at = started - std::chrono::seconds{3};")]),
    ("28-call-start-taken-after-the-call", [
        ("        it->second.called_at = started;",
         "        it->second.called_at = started + std::chrono::seconds{10};")]),
    ("29-no-call-keeps-the-minute", [
        ("                it->second.called_at.reset();", "                static_cast<void>(it);")]),
    ("30-no-call-reported-as-a-result", [
        ("        return std::unexpected(ConnectionError::NextUnusable);\n    }\n\n    TrialResult out;",
         "        return std::unexpected(ConnectionError::StoreUnavailable);\n    }\n\n    TrialResult out;")]),
    ("31-lock-held-over-the-call", [
        ("const TokenCall call =\n        call_token_endpoint(",
         "const TokenCall call =\n        (std::lock_guard<std::mutex>{mu_}, call_token_endpoint)(")]),
    ("32-policy-seam-ignored", [
        ("cfg_.policy.has_value() ? *cfg_.policy : next->connection.destination_policy()",
         "next->connection.destination_policy()")]),
    ("33-deadline-seam-ignored", [
        ("        cfg_.deadline.has_value()\n", "        false\n")]),
    ("34-deadline-doubled", [
        ("(kTokenFetchDeadline);", "(kTokenFetchDeadline) * 2;")]),
    ("35-scheme-fixed", [
        ("cfg_.url_scheme, policy,\n", "\"https\", policy,\n")]),
    # -- the result
    ("36-token-not-ok", [
        ("call.token.has_value() ? std::string_view{\"ok\"} : fixed_failure_result(call.kind)",
         "fixed_failure_result(call.kind)")]),
    ("37-refused-reported-unavailable", [
        ("    case TokenFaultKind::Refused:\n        return \"refused\";",
         "    case TokenFaultKind::Refused:\n        return \"unavailable\";")]),
    ("38-invalid-reported-unavailable", [
        ("        return \"invalid_response\";", "        return \"unavailable\";")]),
    ("39-status-class-always-2xx", [
        ("        if (in == known)\n            return known;", "        if (true)\n            return known;")]),
    ("40-status-class-dropped", [
        ("out.status_class = fixed_status_class(call.note->status_class);",
         "out.status_class = \"none\";")]),
    ("41-no-log-line", [
        ("        spdlog::info(\"outbound_credential_trial: connection {} result {}\", id, result);",
         "        static_cast<void>(id);\n        static_cast<void>(result);")]),
    ("42-log-line-adds-the-class", [
        ("    log_finished(id, out.result);\n    return out;",
         "    log_finished(id, std::string{out.result} + \" \" + std::string{out.status_class});\n    return out;")]),
    # -- the hint of a running test, the null guard, the fixed result and the clock
    # Killed by "T-TRIAL threads: two tests run at once, a third and a repeat are refused while
    # they run" (the hint of a running connection whose call has started is the time left).
    ("43-started-call-hint-only-when-not-running", [
        ("        if (s.called_at.has_value()) {\n            // The call has started",
         "        if (!s.running && s.called_at.has_value()) {\n            // The call has started")]),
    # Killed by "T-TRIAL no call: a trial with no open function or no transport makes no test",
    # section "no open function" (the call of an empty function throws).
    ("44-null-open-guard-removed", [
        ("held.trial_ != this || !cfg_.open || !cfg_.transport",
         "held.trial_ != this || !cfg_.transport")]),
    # Killed by the same case, section "no transport" (the open then answers NotFound).
    ("45-null-transport-guard-removed", [
        ("held.trial_ != this || !cfg_.open || !cfg_.transport",
         "held.trial_ != this || !cfg_.open")]),
    # Killed by "T-TRIAL result: each answer of the endpoint gives one result and one status
    # class" (a 503 and a reset answer are `unavailable`).
    ("46-failure-fallthrough-reported-refused", [
        ("        break;\n    }\n    return \"unavailable\";",
         "        break;\n    }\n    return \"refused\";")]),
    # Killed by "T-TRIAL no call: a clock that throws in admit leaves the limiter as it was".
    ("47-place-counted-before-the-clock-is-read", [
        ("    const Clock::time_point now = now_();\n",
         "    ++running_;\n    const Clock::time_point now = now_();\n")]),
    # Killed by the assertion "the hint is the least there is, never zero or negative" in "T-TRIAL
    # limit: a slot whose interval is over is dropped, and a running one never is" (a running call
    # older than the interval is refused with a hint of 1 ms).
    ("48-retry-hint-lower-bound-zero", [
        ("std::chrono::ceil<std::chrono::milliseconds>(left), std::chrono::milliseconds{1},",
         "std::chrono::ceil<std::chrono::milliseconds>(left), std::chrono::milliseconds{0},")]),
    # -- the TLS trust settings of the connection
    # Killed by "T-TRIAL request: the TLS settings follow the token address table, as a send does".
    ("49-trial-sends-the-connections-settings-whole", [
        ("token_endpoint_tls(next->connection.spec), next->credential",
         "next->connection.spec.tls, next->credential")]),
    ("50-trial-sends-no-settings", [
        ("token_endpoint_tls(next->connection.spec), next->credential",
         "std::nullopt, next->credential")]),
    # -- our client certificate on the token call. Each comment names the test case that kills the
    # mutant (test_outbound_credential_trial.cpp, "T-TRIAL client key: ...").
    # The key is read after the minute is recorded as used. Killed by "a key that cannot be read ends
    # the test with its own error, contacts nobody and leaves the minute unused" (the test made at
    # once, once fixed, is refused as too soon).
    ("51-trial-key-read-after-the-minute-is-used", [
        ("    const auto identity = load_token_identity(cfg_.client_identities, next->connection.spec);\n    if (!identity) {\n        if (identity.error() == ClientIdentityFault::CertificateExpired) {\n            log_finished(id, connection_error_name(ConnectionError::ClientCertificateExpired));\n            return std::unexpected(ConnectionError::ClientCertificateExpired);\n        }\n        log_finished(id, connection_error_name(ConnectionError::ClientKeyUnavailable));\n        return std::unexpected(ConnectionError::ClientKeyUnavailable);\n    }\n", ""),
        ("        it->second.called_at = started;\n    }\n",
         "        it->second.called_at = started;\n    }\n    const auto identity = load_token_identity(cfg_.client_identities, next->connection.spec);\n    if (!identity) {\n        if (identity.error() == ClientIdentityFault::CertificateExpired) {\n            log_finished(id, connection_error_name(ConnectionError::ClientCertificateExpired));\n            return std::unexpected(ConnectionError::ClientCertificateExpired);\n        }\n        log_finished(id, connection_error_name(ConnectionError::ClientKeyUnavailable));\n        return std::unexpected(ConnectionError::ClientKeyUnavailable);\n    }\n")]),
    # A key fault does not end the test. Killed by the same case.
    ("52-trial-key-fault-ignored", [
        ("    if (!identity) {\n        if (identity.error()", "    if (false) {\n        if (identity.error()"),
        ("                            *identity);", "                            identity ? *identity : ClientIdentityPtr{});")]),
    # An out-of-date certificate is reported as an unusable key. Killed by the same case, row "the
    # certificate is out of date".
    ("53-trial-expired-certificate-read-as-an-unavailable-key", [
        ("        if (identity.error() == ClientIdentityFault::CertificateExpired) {",
         "        if (false) {")]),
    # With no key source the call is made with no identity on it, though the settings name a
    # certificate. Killed by "with no source a test whose
    # call names a certificate is not made".
    ("54-trial-no-source-calls-without-the-certificate", [
        ("    const auto identity = load_token_identity(cfg_.client_identities, next->connection.spec);\n",
         "    const auto identity = cfg_.client_identities == nullptr\n"
         "                              ? std::expected<ClientIdentityPtr, ClientIdentityFault>{ClientIdentityPtr{}}\n"
         "                              : load_token_identity(cfg_.client_identities, next->connection.spec);\n")]),
    # The identity is read and not put on the call. Killed by "the call to the connection's own
    # endpoint carries the identity, and a call to any other endpoint reads no key".
    ("55-trial-identity-not-put-on-the-call", [
        ("next->credential, deadline,\n                            *identity);",
         "next->credential, deadline);")]),
    # The key is read for the connection's own settings, whatever the token endpoint is. Killed by
    # the same case, row "another host".
    ("56-trial-key-read-for-the-connections-own-settings", [
        ("load_token_identity(cfg_.client_identities, next->connection.spec);",
         "load_client_identity(cfg_.client_identities, next->connection.spec.tls);")]),
]

def hashes():
    files = sorted((REPO / SRC).glob("outbound_*"))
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


def check_anchors():
    bad = 0
    text = (REPO / SRC / "outbound_credential_trial.cpp").read_text(encoding="utf-8")
    for name, patches in MUTANTS:
        try:
            patch(text, patches, name)
            print(f"{name}: anchors found")
        except ValueError as e:
            bad += 1
            print(f"{name}: ERROR {e}")
    return 1 if bad else 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", type=Path)
    ap.add_argument("--only", default="")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--report")
    ap.add_argument("--baseline-only", action="store_true")
    ap.add_argument("--check-anchors", action="store_true")
    args = ap.parse_args()
    if args.check_anchors:
        return check_anchors()
    if args.build is None:
        print("--build is required")
        return 2
    before = hashes()
    selected = [(n, "outbound_credential_trial.cpp", p) for n, p in MUTANTS if args.only in n]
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
            note("BASELINE ONLY: no mutant was run")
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
    scope = ("BASELINE ONLY" if args.baseline_only
             else "PARTIAL RUN" if args.only else "ALL MUTANTS KILLED")
    note(scope if ok else "FAILED")
    if args.report:
        Path(args.report).write_text("\n".join(lines) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
