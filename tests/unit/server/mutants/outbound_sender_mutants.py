#!/usr/bin/env python3
"""Mutation suite for the outbound sender, the sender's request-store writes and the credential open (PR 1.6).

Each mutant is one text patch applied to a COPY of the server sources in a fresh temporary
directory. The sources under test and the request, enqueue service and request store test files
are compiled with the compile commands of an existing build directory, the runner's own main,
and linked against that build's libraries; only those objects come from the copy. The real files are only ever read: their SHA-256 is checked before and after.
The wiring mutants are judged by the seam gate's checks 14 and 16 on the patched server.cpp text,
not by a build.

  * The unmodified copy (baseline) must pass, run at least one case and skip none.
  * A mutant is KILLED when the build succeeds, the run reports the baseline's case count and at
    least one case fails. A build failure, a timeout, a crash or a patch whose anchor is not found
    exactly once is an ERROR, never a kill.

The store cases need Postgres: YUZU_TEST_POSTGRES_DSN must be set
(docs/postgres-store-playbook.md step 7).

Not a meson test: it is run by hand, one C++ build at a time:
  nice -n 19 python3 <this file> --build DIR --report FILE

usage: outbound_sender_mutants.py --build DIR [--source DIR] [--only SUBSTR] [--jobs N]
                                      [--report FILE] [--baseline-only] [--check-anchors]
--build is a configured and built meson directory whose source tree is at the commit under test.
Exit 0 only when the baseline passes and every selected mutant is killed.

  --baseline-only   build, link and run the unmodified copy, print its case count, and stop (no
                    mutant). Run it as soon as the suite is changed, before a final run:
                      YUZU_TEST_POSTGRES_DSN=... nice -n 19 python3 \\
                        tests/unit/server/mutants/outbound_sender_mutants.py \\
                        --build DIR --baseline-only --report FILE
  --check-anchors   no build and no database: apply every patch of every source mutant (the
                    MUTANTS list; the WIRING_MUTANTS patches are not checked) to the real file in
                    memory (an anchor that is not found exactly once is an ERROR). Needs no
                    --build.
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
    "outbound_request", "outbound_request_store", "outbound_sender", "outbound_tls",
    "outbound_backoff",
    "outbound_send_pacer", "outbound_audit_reconciler", "outbound_connection_store", "auth"))
TESTS = ("tests/unit/test_runner_main.cpp",) + tuple(f"tests/unit/server/{n}.cpp" for n in (
    "test_outbound_sender", "test_outbound_request_store_claim", "test_outbound_backoff",
    "test_outbound_send_pacer", "test_outbound_audit_reconciler", "test_outbound_connection_store",
    "test_rbac_account_lifecycle_guard"))

# name, file, [(old, new)]
MUTANTS = [
    ("01-claim-fence-removed", "outbound_request_store.cpp", [
        ('fence_sql(fence) + " RETURNING " + record_columns(true);',
         'std::string{"true"} + " RETURNING " + record_columns(true);')]),
    ("02-settle-fence-removed", "outbound_request_store.cpp", [
        ('"claim_is_probe = $12::boolean AND " +\n            fence_sql(fence) + " RETURNING id";',
         '"claim_is_probe = $12::boolean AND " +\n            std::string{"true"} + " RETURNING id";')]),
    ("03-settle-ignores-token", "outbound_request_store.cpp", [
        ('"WHERE id = $1::uuid AND attempt_token = $2::uuid AND state = \'sending\' AND "\n            "claim_is_probe = $12::boolean AND " +',
         '"WHERE id = $1::uuid AND ($2::uuid IS NOT NULL) AND state = \'sending\' AND "\n            "claim_is_probe = $12::boolean AND " +')]),
    ("04-intent-ignores-claim-expiry", "outbound_request_store.cpp", [
        ('"state = \'sending\' AND claim_expires_at > now() AND " +', '"state = \'sending\' AND " +')]),
    ("05-intent-skipped", "outbound_sender.cpp", [
        ("const auto intent =\n            deps_.backend.record_send_intent(rec_.id, token_, *f, intent_probe_delay());",
         "const std::expected<bool, RequestError> intent = true;\n        static_cast<void>(f);")]),
    ("06-send-despite-refused-intent", "outbound_sender.cpp", [
        ("        if (!*intent) {\n            spdlog::info(\"outbound_sender: request {}: the intent was refused; not sent\", rec_.id);\n            return BeforeSend::Stop;\n        }\n",
         "        if (!*intent) {\n            spdlog::info(\"outbound_sender: request {}: the intent was refused; not sent\", rec_.id);\n        }\n")]),
    ("07-reclaim-returns-to-pending", "outbound_request_store.cpp", [
        ("THEN 'needs_resolution' ELSE 'retry_wait' END", "THEN 'needs_resolution' ELSE 'pending' END")]),
    ("08-reclaim-ignores-the-attempt-row", "outbound_request_store.cpp", [
        ('"EXISTS (SELECT 1 FROM outbound_request_store.attempt a WHERE a.request_id = r.id AND "',
         '"(false AND EXISTS (SELECT 1 FROM outbound_request_store.attempt a WHERE a.request_id = r.id AND "'),
        ('"a.attempt_token = r.attempt_token)";', '"a.attempt_token = r.attempt_token))";')]),
    ("09-paused-check-removed", "outbound_sender.cpp", [
        ("if (snapshot.paused)", "if (false && snapshot.paused)")]),
    ("10-allowed-check-removed", "outbound_sender.cpp", [
        ("if (!snapshot.allows(rec_.pack, rec_.definition_id))", "if (false)")]),
    ("11-pack-digest-compare-removed", "outbound_sender.cpp", [
        ("if (to_hex(pack->digest()) != rec_.pack_digest_hex)", "if (false)")]),
    ("12-binding-compare-removed", "outbound_connection_store.cpp", [
        ("if (!std::ranges::equal(all.subspan(at[i], length[i]), binding.fields[i]))",
         "if (false && !std::ranges::equal(all.subspan(at[i], length[i]), binding.fields[i]))")]),
    ("13-snapshot-compare-removed", "outbound_connection_store.cpp", [
        ("if (stored.spec != snapshot.spec || stored.paused != snapshot.paused ||\n        stored.revision != snapshot.revision)",
         "if (false)")]),
    ("14-mismatch-report-removed", "outbound_connection_store.cpp", [
        ("on_binding_mismatch_(snapshot.id, column);", "static_cast<void>(column);")]),
    ("16-missing-secret-branch-removed", "outbound_connection_store.cpp", [
        ("(void)codec_.decrypt(secret_id(stored.id), Bytes{});", ";")]),
    ("17-wipe-removed", "outbound_sender.cpp", [
        ("::yuzu::secure_zero(request_->headers[index_].second);", ";")]),
    ("18-intent-audit-first-removed", "outbound_sender.cpp", [
        ('if (!audit(kIntentAction, "attempted", base_detail() + check_tag()))',
         'if (false && !audit(kIntentAction, "attempted", base_detail() + check_tag()))')]),
    ("19-settle-does-not-set-audit-owed", "outbound_request_store.cpp", [
        ('"audit_owed = true, attempt_token = NULL, claim_expires_at = NULL, updated_at = now() "',
         '"audit_owed = audit_owed, attempt_token = NULL, claim_expires_at = NULL, updated_at = now() "')]),
    ("20-fixed-time-instead-of-now", "outbound_request_store.cpp", [
        ('"claim_expires_at = now() + make_interval(secs => $1::double precision), "',
         '"claim_expires_at = to_timestamp(0) + make_interval(secs => $1::double precision), "')]),
    ("22-reclaim-after-intent-does-not-set-audit-owed", "outbound_request_store.cpp", [
        ('audit_owed = r.audit_owed OR " +\n            kHadIntent +\n            ", attempt_token = NULL',
         'audit_owed = r.audit_owed" +\n            ", attempt_token = NULL')]),
    ("23-reclaim-fence-removed", "outbound_request_store.cpp", [
        ('fence_sql(fence) +\n            " ORDER BY claim_expires_at, id LIMIT $1::bigint FOR UPDATE SKIP LOCKED";',
         'std::string{"true"} +\n            " ORDER BY claim_expires_at, id LIMIT $1::bigint FOR UPDATE SKIP LOCKED";'),
        # the move statement carries the fence too: both are removed
        ('fence_sql(fence) + " RETURNING r.id::text, r.state";', 'std::string{"true"} + " RETURNING r.id::text, r.state";')]),
    ("24-recheck-ignores-leadership", "outbound_sender.cpp", [
        ("if (!leading || stopping || !room) {", "if (stopping || !room) {")]),
    ("25-recheck-ignores-claim-room", "outbound_sender.cpp", [
        ("if (!leading || stopping || !room) {", "if (!leading || stopping) {")]),
    ("26-late-result-skipped-without-a-fence", "outbound_sender.cpp", [
        ("            count_stale();\n            record_late(spec);\n            return false;\n        }\n        const auto settled",
         "            return false;\n        }\n        const auto settled")]),
    ("27-pre-intent-claim-room-check-removed", "outbound_sender.cpp", [
        ("        if (!claim_has_room())\n            return refuse(SendRefusal::ClaimTooShort);\n", "")]),
    ("28-submitter-active-account-check-removed", "auth.cpp", [
        ('        note_lifecycle_store_failure("grant_read");\n        return std::nullopt;\n    }\n    return *active;',
         '        note_lifecycle_store_failure("grant_read");\n        return std::nullopt;\n    }\n    return true;')]),
    # The claim does not take a retry_wait request that owes its earlier attempt's outcome row.
    # Killed by "an owed retry_wait request is not claimed until its row is stored".
    ("33-claim-takes-an-owed-retry-wait-request", "outbound_request_store.cpp", [
        ("\"now() AND NOT (r.audit_owed AND r.state = 'retry_wait')\";", '"now()";'),
        ("(state IN ('pending','retry_wait') AND NOT (audit_owed AND state = 'retry_wait')) ",
         "(state IN ('pending','retry_wait')) ")]),
    # The pick (the inner term) alone is dropped: the outer re-check refuses the picked row, so
    # the claim answers nothing while another request is due. Killed by the same case.
    ("33b-claim-picks-an-owed-retry-wait-request", "outbound_request_store.cpp", [
        ("\"now() AND NOT (r.audit_owed AND r.state = 'retry_wait')\";", '"now()";')]),
    # The guard also holds a pending request that carries the flag. Killed by "a pending request
    # is claimed whatever its audit flag says".
    ("34-claim-holds-a-pending-request-that-owes-a-row", "outbound_request_store.cpp", [
        ("\"now() AND NOT (r.audit_owed AND r.state = 'retry_wait')\";", "\"now() AND NOT r.audit_owed\";"),
        ("(state IN ('pending','retry_wait') AND NOT (audit_owed AND state = 'retry_wait')) ",
         "(state IN ('pending','retry_wait') AND NOT audit_owed) ")]),
    # The guard reads the submit flag too. Killed by "an owed retry_wait request is not claimed
    # until its row is stored" (the submit flag stays set after the row is stored).
    ("35-claim-guard-reads-the-submit-flag", "outbound_request_store.cpp", [
        ("\"now() AND NOT (r.audit_owed AND r.state = 'retry_wait')\";",
         "\"now() AND NOT ((r.audit_owed OR r.submit_audit_owed) AND r.state = 'retry_wait')\";"),
        ("(state IN ('pending','retry_wait') AND NOT (audit_owed AND state = 'retry_wait')) ",
         "(state IN ('pending','retry_wait') AND NOT ((audit_owed OR submit_audit_owed) AND state = "
         "'retry_wait')) ")]),
    # The oldest-owed read counts a request that is being sent. Killed by "the oldest owed row is
    # the age of the oldest owed request that is not sending".
    ("36-oldest-owed-read-counts-a-sending-request", "outbound_request_store.cpp", [
        ("\"0)::bigint FROM outbound_request_store.request WHERE audit_owed AND state <> 'sending'\",",
         "\"0)::bigint FROM outbound_request_store.request WHERE audit_owed\",")]),
    # The oldest-owed read reads the submit flag too (the enqueue sets it on every new request).
    ("37-oldest-owed-read-counts-the-submit-flag", "outbound_request_store.cpp", [
        ("\"0)::bigint FROM outbound_request_store.request WHERE audit_owed AND state <> 'sending'\",",
         "\"0)::bigint FROM outbound_request_store.request WHERE (audit_owed OR submit_audit_owed) \"\n"
         "        \"AND state <> 'sending'\",")]),
    # The oldest-owed read answers the youngest owed row's age, not the oldest's.
    ("38-oldest-owed-read-answers-the-youngest", "outbound_request_store.cpp", [
        ("now() - min(updated_at)", "now() - max(updated_at)")]),
    # The sender does not set the gauge from the read. Killed by "the oldest-owed gauge is seeded
    # at zero, is set from the backend's read, and keeps its last value when the read fails".
    ("39-oldest-owed-gauge-not-set-from-the-read", "outbound_sender.cpp", [
        ("deps_.metrics->gauge(kAuditOwedOldestMetric).set(static_cast<double>(*oldest));",
         "static_cast<void>(oldest);")]),
    # The gauge is zeroed when the read fails, instead of keeping its last value.
    ("40-oldest-owed-gauge-zeroed-when-the-read-fails", "outbound_sender.cpp", [
        ("            deps_.metrics->gauge(kAuditOwedOldestMetric).set(static_cast<double>(*oldest));\n",
         "            deps_.metrics->gauge(kAuditOwedOldestMetric).set(static_cast<double>(*oldest));\n"
         "        else\n            deps_.metrics->gauge(kAuditOwedOldestMetric).set(0);\n")]),
    # The request is prepared with no TLS settings. Killed by "sender: the connection's TLS
    # settings are on the mutation it sends" and its twins for a read and a check.
    ("41-prepared-request-drops-the-tls-settings", "outbound_sender.cpp", [
        ("            made->request.tls = snapshot.spec.tls;\n", "")]),
    # Only the floor is carried. Killed by the same cases (the CA bundle and the pins are absent).
    ("42-prepared-request-carries-only-the-floor", "outbound_sender.cpp", [
        ("            made->request.tls = snapshot.spec.tls;\n",
         "            if (snapshot.spec.tls)\n"
         "                made->request.tls =\n"
         "                    TlsSettings{std::string{}, {}, snapshot.spec.tls->min_version};\n")]),
    # The pins are dropped and the rest kept. Killed by the same cases.
    ("43-prepared-request-drops-the-pins", "outbound_sender.cpp", [
        ("            made->request.tls = snapshot.spec.tls;\n",
         "            made->request.tls = snapshot.spec.tls;\n"
         "            if (made->request.tls)\n"
         "                made->request.tls->spki_pins.clear();\n")]),
    # -- our client certificate (the key file of a connection that names one). Each comment names the
    # test case of test_outbound_sender.cpp, "sender client key: ...", that kills the mutant. A
    # twin for a duplicate look belongs to the duplicate look suite.
    # Both faults are refused outright instead of held. Killed by "a fault the source reports maps
    # to its own refusal" and "a key that cannot be used holds the request with no intent and no
    # attempt, and the same request sends once it can".
    ("44-client-key-faults-are-denials", "outbound_sender.hpp", [
        ("    case SendRefusal::TokenRefused:\n    case SendRefusal::ClientKeyUnavailable:\n"
         "    case SendRefusal::ClientCertificateExpired:\n        return true;",
         "    case SendRefusal::TokenRefused:\n        return true;")]),
    # The key is read after the intent audit row. Killed by "the key is read after the credential
    # and before the intent, and the send carries it" and "a key that cannot be used holds the request
    # with no intent and no attempt...".
    ("45-client-key-read-after-the-intent-row", "outbound_sender.cpp", [
        ("        {\n            auto identity = load_client_identity(deps_.client_identities, snapshot.spec.tls);\n            if (!identity)\n                return refuse(identity.error() == ClientIdentityFault::CertificateExpired\n                                  ? SendRefusal::ClientCertificateExpired\n                                  : SendRefusal::ClientKeyUnavailable);\n            prepared_->request.client_identity = std::move(*identity);\n        }\n", ""),
        ("            return refuse(SendRefusal::AuditUnavailable);\n        const auto f = fence();",
         "            return refuse(SendRefusal::AuditUnavailable);\n        {\n            auto identity = load_client_identity(deps_.client_identities, snapshot.spec.tls);\n            if (!identity)\n                return refuse(identity.error() == ClientIdentityFault::CertificateExpired\n                                  ? SendRefusal::ClientCertificateExpired\n                                  : SendRefusal::ClientKeyUnavailable);\n            prepared_->request.client_identity = std::move(*identity);\n        }\n        const auto f = fence();")]),
    # A connection that names a certificate is sent with no identity on it when there is no source
    # to read it from. Killed by "with no source a connection that names a certificate is held and
    # nothing is sent".
    ("46-client-key-no-source-sends-without-the-certificate", "outbound_sender.cpp", [
        ("            auto identity = load_client_identity(deps_.client_identities, snapshot.spec.tls);\n",
         "            auto identity = deps_.client_identities == nullptr\n"
         "                                ? std::expected<ClientIdentityPtr, ClientIdentityFault>{ClientIdentityPtr{}}\n"
         "                                : load_client_identity(deps_.client_identities, snapshot.spec.tls);\n")]),
    # The identity is read and not put on the request. Killed by "the key is read after the
    # credential and before the intent, and the send carries it".
    ("47-client-identity-not-put-on-the-request", "outbound_sender.cpp", [
        ("            prepared_->request.client_identity = std::move(*identity);\n", "")]),
    # The sender re-validates a stored connection by the policy of a write: a stored client chain
    # that the policy refuses ends the request as connection_invalid and is no hold. Killed by
    # "sender client key: a stored chain that the write policy refuses holds the request, and a
    # request of another connection is delivered".
    ("49-stored-chain-judged-by-the-write-policy", "outbound_sender.cpp", [
        ("        if (validate_stored_connection(checked, deps_.catalogue))\n",
         "        if (validate_connection(checked, deps_.catalogue))\n")]),
    # An expired certificate is held under the key's reason. Killed by "an expired certificate holds
    # under its own reason, and sends again once the clock is right".
    ("48-expired-certificate-held-as-an-unavailable-key", "outbound_sender.cpp", [
        ("                return refuse(identity.error() == ClientIdentityFault::CertificateExpired\n"
         "                                  ? SendRefusal::ClientCertificateExpired\n"
         "                                  : SendRefusal::ClientKeyUnavailable);",
         "                return refuse(SendRefusal::ClientKeyUnavailable);")]),
]
# name, old, new, check (14 or 16 of tests/test_outbound_seam_lexical.py)
WIRING_MUTANTS = [
    ("15-mismatch-sink-unwired", "outbound_connection_store_->set_binding_mismatch_sink(\n",
     "static_cast<void>(\n", "check14"),
    ("21-join-order-swapped",
     "        if (outbound_sender_thread_.joinable())\n            outbound_sender_thread_.join();\n        outbound_sender_.reset();",
     "        outbound_sender_.reset();\n        if (outbound_sender_thread_.joinable())\n            outbound_sender_thread_.join();",
     "check16"),
    ("30-sender-thread-started-without-the-recheck",
     "if (outbound_sender_ && !teardown_complete_ &&\n                !stop_requested_.load(std::memory_order_acquire)) {\n                outbound_sender_thread_",
     "if (outbound_sender_ && true) {\n                outbound_sender_thread_", "check16"),
    ("32-sender-pointer-tested-outside-the-lock",
     "        {\n            std::lock_guard<std::mutex> life(lifecycle_mu_);\n            // The pointer is read under the lock too: stop() resets it under this mutex.\n            if (outbound_sender_ && !teardown_complete_ &&",
     "        if (outbound_sender_) {\n            std::lock_guard<std::mutex> life(lifecycle_mu_);\n            if (!teardown_complete_ &&", "check16"),
    ("31-mismatch-sink-not-cleared-in-stop",
     "            outbound_connection_store_->set_binding_mismatch_sink({});\n", "", "check16"),
]


def hashes():
    files = [REPO / SRC / "server.cpp", REPO / SRC / "auth.cpp"]
    files += sorted((REPO / SRC).glob("outbound_*"))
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


def wiring_mutant(name, old, new, check):
    """True when the named seam check passes on the real server.cpp and fails on the patched one."""
    spec = importlib.util.spec_from_file_location("gate", REPO / "tests/test_outbound_seam_lexical.py")
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    text = (REPO / SRC / "server.cpp").read_text(encoding="utf-8")
    fn = getattr(gate, check)
    return not fn(text) and bool(fn(patch(text, [(old, new)], name)))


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
        bad = 0
        for name, target, patches in MUTANTS:
            try:
                patch((REPO / SRC / target).read_text(encoding="utf-8"), patches, name)
                print(f"{name}: anchors found")
            except ValueError as e:
                bad += 1
                print(f"{name}: ERROR {e}")
        return 1 if bad else 0
    if args.build is None:
        print("--build is required")
        return 2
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
            for name, old, new, check in wiring:
                killed = wiring_mutant(name, old, new, check)
                ok = ok and killed
                note(f"{name}: {'KILLED (seam gate ' + check + ')' if killed else 'SURVIVED'}")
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
