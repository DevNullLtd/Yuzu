#!/usr/bin/env python3
"""Mutation suite for the OAuth client credentials token module (PR 3.1).

Each mutant is one text patch applied to a COPY of the server sources in a fresh temporary
directory. The token module, the connection rules (for the cache fingerprint) and the sender (for
the rejection rule), and the token and sender-token unit tests with the fake vendor fixture, are
compiled with the compile commands of an existing build directory, the runner's own main, and
linked against that build's libraries; only those objects come from the copy. The real files are
only ever read: their SHA-256 is checked before and after the run.

  * The unmodified copy (baseline) must pass, run at least one case and skip none.
  * A mutant is KILLED when the build succeeds, the run reports the baseline's case count and at
    least one case fails. A build failure, a timeout, a crash or a patch whose anchor is not found
    exactly once is an ERROR, never a kill.
  * No test of these units needs Postgres.

Not a meson test: it is run by hand, one C++ build at a time:
  nice -n 19 python3 <this file> --build DIR --report FILE

usage: outbound_token_mutants.py --build DIR [--only SUBSTR] [--jobs N] [--report FILE]
                                 [--baseline-only] [--check-anchors]
--build is a configured and built meson directory whose source tree is at the commit under test.
Exit 0 only when the baseline passes and every selected mutant is killed.

  --baseline-only   build, link and run the unmodified copy, print its case count, and stop (no
                    mutant). Run it as soon as the suite is written or changed, before a final run.
  --check-anchors   no build: apply every patch of every mutant to the real file in memory (an
                    anchor that is not found exactly once is an ERROR). Needs no --build.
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
SOURCES = tuple(f"{SRC}/{n}.cpp" for n in ("outbound_token", "outbound_connection",
                                           "outbound_tls", "outbound_sender"))
TESTS = ("tests/unit/test_runner_main.cpp",) + tuple(f"tests/unit/server/{n}.cpp" for n in (
    "fake_vendor/fake_vendor", "test_outbound_token", "test_outbound_sender_token"))

# name, file under server/core/src, [(old, new)]. Every anchor must occur exactly once.
MUTANTS = [
    ("01-single-flight-wait-dropped", "outbound_token.cpp", [
        ("            if (e.fetching) {\n                if (SteadyClock::now() >= give_up)",
         "            if (false && e.fetching) {\n                if (SteadyClock::now() >= give_up)")]),
    ("02-failure-memory-skipped", "outbound_token.cpp", [
        ("if (e.last_fault && e.not_before > t)", "if (false && e.last_fault && e.not_before > t)")]),
    ("03-margin-removed", "outbound_token.hpp", [
        ("return quarter < cap ? quarter : cap;", "return std::chrono::steady_clock::duration::zero() * quarter.count() * cap.count();")]),
    ("04-token-type-check-removed", "outbound_token.cpp", [
        ('!detail::ascii_iequals(type_at->get_ref<const std::string&>(), "bearer"))',
         'false)')]),
    ("05-expires-in-bound-removed", "outbound_token.cpp", [
        ("if (seconds < 1 || seconds > static_cast<std::uint64_t>(kMaxTokenLifetime.count()))",
         "if (false)")]),
    ("06-absent-expires-in-is-unbounded", "outbound_token.cpp", [
        ("std::chrono::seconds lifetime = kDefaultTokenLifetime;",
         "std::chrono::seconds lifetime = kMaxTokenLifetime;")]),
    ("07-response-size-cap-removed", "outbound_token.cpp", [
        ("    if (body.size() > kMaxTokenResponseBytes)\n        return std::unexpected(TokenParseFault::TooLarge);\n",
         "")]),
    ("08-3xx-read-as-refused", "outbound_token.cpp", [
        ("if (status >= 400 && status <= 499) {", "if (status >= 300 && status <= 499) {")]),
    ("09-client-secret-in-body-for-basic", "outbound_token.cpp", [
        ("    if (!basic) {\n        request.body.append(\"&client_id=\");",
         "    if (true) {\n        request.body.append(\"&client_id=\");")]),
    ("10-scope-not-encoded", "outbound_token.cpp", [
        ("append_encoded(request.body, oauth.scope);", "request.body.append(oauth.scope);")]),
    ("11-client-secret-not-encoded", "outbound_token.cpp", [
        ("append_encoded(request.body, as_text(client_secret));",
         "request.body.append(as_text(client_secret));")]),
    ("12-basic-reserved-check-removed", "outbound_token.cpp", [
        ("if (basic && !(all_unreserved(client_id) && all_unreserved(client_secret)))", "if (false)")]),
    ("13-fingerprint-compare-removed", "outbound_token.cpp", [
        ("!it->second.fetching && it->second.fingerprint != fingerprint) {",
         "!it->second.fetching && false) {")]),
    ("14-fingerprint-ignores-revision", "outbound_connection.cpp", [
        ("    append_field(out, std::to_string(connection.revision));\n", "")]),
    ("15-fingerprint-ignores-token-host", "outbound_connection.cpp", [
        ("    append_field(out, spec.oauth.token_host);\n", "")]),
    ("16-proven-always-true", "outbound_token.cpp", [
        ("        if (it->second.proven)\n            action = RejectAction::Refresh;",
         "        if (true)\n            action = RejectAction::Refresh;")]),
    ("17-proven-never-set", "outbound_token.cpp", [
        ("        it->second.proven = true;", "        it->second.proven = false;")]),
    ("18-rejection-rule-ignores-by-rule", "outbound_sender.cpp", [
        ("if (evaluation.by_rule && tokens_.report_rejected(", "if (tokens_.report_rejected(")]),
    ("19-waiter-timeout-starts-its-own-fetch", "outbound_token.cpp", [
        ("            if (e.fetching) {\n                if (SteadyClock::now() >= give_up)",
         "            if (e.fetching && SteadyClock::now() < give_up) {\n                if (SteadyClock::now() >= give_up)")]),
    ("20-refused-held-by-backoff", "outbound_token.cpp", [
        ("        if (fault.kind == TokenFaultKind::Refused)\n            fault.retry_in = kAuthHold;\n        else if",
         "        if (false)\n            fault.retry_in = kAuthHold;\n        else if")]),
    ("21-401-read-as-unavailable", "outbound_token.cpp", [
        ("        fail(TokenFaultKind::Refused);\n        return out;\n    }\n    fail(TokenFaultKind::InvalidResponse);",
         "        fail(TokenFaultKind::Unavailable);\n        return out;\n    }\n    fail(TokenFaultKind::InvalidResponse);")]),
    ("22-hit-ignores-expiry", "outbound_token.cpp", [
        ("if (!e.token.empty() && t < e.usable_until) {", "if (!e.token.empty()) {")]),
    ("23-lifetime-counted-from-after-the-send", "outbound_token.cpp", [
        ("    out.fetched_at = now_();\n", ""),
        ("    out.token = std::move(call.token);",
         "    out.fetched_at = now_();\n    out.token = std::move(call.token);")]),
    ("24-failures-not-reset-by-a-success", "outbound_token.cpp", [
        ("                mine->failures = 0;\n", "")]),
    ("25-expires-in-ignored", "outbound_token.cpp", [
        ("lifetime = std::chrono::seconds{static_cast<std::int64_t>(seconds)};",
         "lifetime = kDefaultTokenLifetime;")]),
    ("26-stale-generation-drops-the-entry", "outbound_token.cpp", [
        ("!it->second.fetching && !it->second.token.empty() &&\n        it->second.generation == generation) {",
         "!it->second.fetching && !it->second.token.empty()) {")]),
    ("27-exception-guard-never-resets", "outbound_token.cpp", [
        ("        if (done_)\n            return;\n        try {", "        if (true)\n            return;\n        try {")]),
    ("28-call-ignores-the-deadline-it-is-given", "outbound_token.cpp", [
        ("transport.send(*request, Deadline{SteadyClock::now() + deadline});",
         "transport.send(*request, Deadline{SteadyClock::now() + kTokenFetchDeadline});")]),
    ("29-fetch-passes-a-fixed-deadline", "outbound_token.cpp", [
        ("token_endpoint_tls(snapshot.spec), *opened, cfg_.fetch_deadline,\n                            *identity);",
         "token_endpoint_tls(snapshot.spec), *opened, kTokenFetchDeadline,\n                            *identity);")]),
    ("30-429-read-as-refused", "outbound_token.cpp", [
        ("if (status == 408 || status == 425 || status == 429 || (status >= 500 && status <= 599)) {",
         "if (status == 408 || status == 425 || (status >= 500 && status <= 599)) {")]),
    ("31-call-reads-retry-after-from-every-status", "outbound_token.cpp", [
        ("    if (status >= 400 && status <= 499) {\n        fail(TokenFaultKind::Refused);\n        return out;",
         "    if (status >= 400 && status <= 499) {\n        fail(TokenFaultKind::Refused);\n"
         "        const auto wall = std::chrono::system_clock::now();\n"
         "        out.retry_after = read_throttle(ThrottleSource::RetryAfter, "
         "HeaderView{core.response_headers}, EvalContext{wall, wall + kRetryAfterHorizonCap});\n"
         "        return out;")]),
    ("32-unbuildable-credential-leaves-a-note", "outbound_token.cpp", [
        ("        // call is made, and the operator has to change the credential or the style.\n        out.kind = TokenFaultKind::Refused;\n        return out;",
         "        // call is made, and the operator has to change the credential or the style.\n        out.kind = TokenFaultKind::Refused;\n        out.note = TokenFetchNote{\"refused\", \"none\"};\n        return out;")]),
    ("33-call-takes-the-policy-from-the-request-default", "outbound_token.cpp", [
        ("    auto request =\n        build_token_request(oauth, url_scheme, policy, credential.user(), credential.secret());",
         "    auto request = build_token_request(oauth, url_scheme, DestinationPolicy::legacy_delivery(),\n"
         "                                       credential.user(), credential.secret());")]),
    ("34-call-takes-the-scheme-from-a-constant", "outbound_token.cpp", [
        ("        build_token_request(oauth, url_scheme, policy, credential.user(), credential.secret());",
         "        build_token_request(oauth, \"https\", policy, credential.user(), credential.secret());")]),
    # -- the TLS trust settings of the connection
    # Killed by "T-TOK tls call: the settings the caller gives are on the one request".
    ("35-call-drops-the-settings", "outbound_token.cpp", [
        ("    request->tls = tls;\n", "")]),
    # Killed by the same case: the settings are the caller's, never a default.
    ("36-call-sends-the-floor-of-nothing", "outbound_token.cpp", [
        ("    request->tls = tls;\n", "    request->tls = std::nullopt;\n")]),
    # Killed by "T-TOK tls source: the token request carries the connection's settings by its
    # address" (another host must get the floor only).
    ("37-fetch-sends-the-connections-settings-whole", "outbound_token.cpp", [
        ("token_endpoint_tls(snapshot.spec), *opened,", "snapshot.spec.tls, *opened,")]),
    # Killed by the same case (the connection's own endpoint must get every setting).
    ("38-fetch-sends-no-settings", "outbound_token.cpp", [
        ("token_endpoint_tls(snapshot.spec), *opened,", "std::nullopt, *opened,")]),
    # Killed by "T-TOK tls source: a change to any TLS setting drops the cached token" and the
    # sender's "a settings change under an unchanged revision fetches a new token".
    ("39-fingerprint-ignores-the-ca", "outbound_connection.cpp", [
        ("        append_field(out, spec.tls->ca_pem);\n", "")]),
    ("40-fingerprint-ignores-the-pins", "outbound_connection.cpp", [
        ("        for (const auto& pin : spec.tls->spki_pins)\n            append_field(out, pin);\n",
         "")]),
    ("41-fingerprint-ignores-the-floor", "outbound_connection.cpp", [
        ("        append_field(out, name(spec.tls->min_version));\n", "")]),
    # The "1"/"0" marker alone is not a mutant: the settings are the last fields and each field
    # carries its length, so a key with settings differs from one without them either way.
    ("42-fingerprint-ignores-the-settings", "outbound_connection.cpp", [
        ('    append_field(out, spec.tls ? "1" : "0");\n    if (spec.tls) {',
         '    if (false && spec.tls) {')]),
    # -- our client certificate on a token call. Each comment names the test case that kills it
    # (test_outbound_token.cpp, "T-TOK client key: ..."; test_outbound_sender_token.cpp, "sender
    # token client key: ...").
    # "the identity is read for a call to the connection's own endpoint and for no other"
    ("43-token-identity-read-for-the-connections-own-settings", "outbound_token.cpp", [
        ("    return load_client_identity(source, token_endpoint_tls(spec));",
         "    return load_client_identity(source, spec.tls);")]),
    # same case, rows "another host" and "the same host and another port": the settings of another
    # endpoint keep the client certificate
    # "a connection that names no client certificate never reads a key"
    ("44-token-key-read-for-settings-with-no-certificate", "outbound_token.cpp", [
        ("    if (!tls || !tls->has_client_certificate())\n        return ClientIdentityPtr{};",
         "    if (!tls)\n        return ClientIdentityPtr{};")]),
    # "a fault reading the key ends the fetch with no call, no note and no wait, and the next
    # caller reads the key again"
    ("45-token-key-fault-is-remembered", "outbound_token.cpp", [
        ("    return kind == TokenFaultKind::Credential || kind == TokenFaultKind::ClientKeyUnavailable ||\n"
         "           kind == TokenFaultKind::ClientCertificateExpired;",
         "    return kind == TokenFaultKind::Credential;")]),
    # same case, row "certificate expired"
    ("46-token-expired-certificate-read-as-key-unavailable", "outbound_token.cpp", [
        ("        out.kind = identity.error() == ClientIdentityFault::CertificateExpired\n"
         "                       ? TokenFaultKind::ClientCertificateExpired\n"
         "                       : TokenFaultKind::ClientKeyUnavailable;",
         "        out.kind = TokenFaultKind::ClientKeyUnavailable;")]),
    # "with no source a call that names a certificate is never made"
    ("47-token-no-source-sends-without-the-certificate", "outbound_token.cpp", [
        ("    if (source == nullptr)\n        return std::unexpected(ClientIdentityFault::KeyUnavailable);\n",
         "    if (source == nullptr)\n        return ClientIdentityPtr{};\n")]),
    # "a direct call puts the identity it is given on its one request"
    ("48-token-identity-not-put-on-the-request", "outbound_token.cpp", [
        ("    request->client_identity = identity;\n", "")]),
    # The sender hands its token source no key source. Killed by "sender token client key: a token
    # call to the connection's own host and port carries the identity, as does the resource call".
    ("49-sender-gives-its-token-source-no-key-source", "outbound_sender.cpp", [
        ("          .client_identities = deps_.client_identities}) {}", "          .client_identities = nullptr}) {}")]),
    # An expired certificate in a token call is held as an unavailable key. Killed by "sender token
    # client key: a fault reading the key for the token call holds the request with its own reason,
    # no call, no fetch row and no pacer wait" (row "expired").
    ("50-token-expired-certificate-held-as-an-unavailable-key", "outbound_sender.cpp", [
        ("        case TokenFaultKind::ClientCertificateExpired:\n            r = SendRefusal::ClientCertificateExpired;",
         "        case TokenFaultKind::ClientCertificateExpired:\n            r = SendRefusal::ClientKeyUnavailable;")]),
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


def check_anchors(selected):
    """Resolve every patch against the real file with no build. True when every anchor is found
    exactly once and every patch changes its file."""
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
                    help="resolve every patch on the real files; no build")
    args = ap.parse_args()
    if args.check_anchors:
        return 0 if check_anchors([m for m in MUTANTS if args.only in m[0]]) else 1
    if args.build is None:
        ap.error("--build is required (except with --check-anchors)")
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
        elif args.baseline_only:
            pass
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
