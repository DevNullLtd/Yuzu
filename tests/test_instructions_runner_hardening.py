#!/usr/bin/env python3
"""Instruction-runner broadcast verdicts and destructive/forensic safeguards.

Broadcast grading drives exercise() with a fake client/clock and also checks pagination
through the real HTTP client. The targeted tests retain the #5261 governance coverage.

A targeted run changes or reads a real device, so these tests drive ir.main() end to end against
an in-process HTTP server on an ephemeral 127.0.0.1 port and assert what the server SAW: which
POSTs arrived, with which body, and whether the manifest line existed when each one did. The
fake's /api/responses emits the REAL row shape (integer `status`, `error_detail`, no `rc`),
because a fake that emits shapes the server never produces proves nothing about grading.

Runnable standalone: `python3 tests/test_instructions_runner_hardening.py`. Hermetic: loopback
sockets on ephemeral ports and temp dirs only; the test-runs DB writers are replaced.
"""
import contextlib
import errno
import http.server
import io
import json
import os
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "test"))
import instructions_runner as ir  # noqa: E402

AGENT = "agent-under-test"
HOSTNAME = "Box-1"
RUN_ID = "run-5261"
RUNNING, SUCCESS, FAILURE, TIMEOUT, REJECTED = 0, 1, 2, 3, 4


def row(status=SUCCESS, output="x", error_detail="", agent_id=AGENT):
    """A /api/responses row exactly as response_routes.cpp serialises it."""
    return {"id": 1, "instruction_id": "c", "agent_id": agent_id, "timestamp": 1,
            "status": status, "output": output, "error_detail": error_detail}


GOOD = [row()]


class FakeYuzu:
    """Just enough of the dashboard: /login, /api/agents, the execute route and /api/responses."""

    def __init__(self):
        self.posts = []        # {"id", "body", "ua", "manifest": text of the manifest at receipt}
        self.requests = []     # (method, path, user-agent) for every request
        self.logins = 0
        self.inflight = 0
        self.max_inflight = 0
        self.first_post = threading.Event()   # set when the first execute POST has arrived
        self.manifest_path = None
        self.agents = [{"agent_id": AGENT, "hostname": HOSTNAME, "os": "linux", "arch": "x86_64",
                        "agent_version": "9.9.9"}]
        self.agents_code = 200
        self.agents_raw = None         # bytes: replaces the /api/agents body
        self.polls = lambda command_id, n: [{**row(), "instruction_id": command_id}]      # -> rows for poll number n of a command
        self.responses_raw = None      # bytes: replaces the /api/responses body
        self.responses_code = 200
        self.response_pages = None     # offset -> rows, for the real client's pagination path
        self.poll_script = None        # callable(command_id, n) -> (http code, body bytes)
        self.execute_headers = {}      # headers on the execute answer (e.g. a Location)
        self.execute_mode = ""         # "rst" or "close": drop the connection after reading the request
        self.redirect_hits = 0
        self.execute = None            # callable(post) -> (code, bytes, delay_s) or None
        self._polled = {}
        self._lock = threading.Lock()
        fake = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, body, headers=None):
                try:
                    self.send_response(code)
                    for k, v in (headers or {}).items():
                        self.send_header(k, v)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except OSError:
                    pass

            def do_GET(self):
                fake.requests.append(("GET", self.path, self.headers.get("User-Agent")))
                if self.path == "/api/redirected":
                    fake.redirect_hits += 1
                    self._send(200, b'{"command_id": "c-redirected"}')
                elif self.path == "/api/agents":
                    body = fake.agents_raw if fake.agents_raw is not None else \
                        json.dumps(fake.agents).encode()
                    self._send(fake.agents_code, body)
                elif self.path.startswith("/api/responses/"):
                    parsed = ir.urllib.parse.urlsplit(self.path)
                    cid = parsed.path.rsplit("/", 1)[1]
                    offset = int(ir.urllib.parse.parse_qs(parsed.query).get("offset", [0])[0])
                    with fake._lock:
                        n = fake._polled[cid] = fake._polled.get(cid, 0) + 1
                    if fake.poll_script:
                        code, body = fake.poll_script(cid, n)
                        self._send(code, body)
                        return
                    rows = (fake.response_pages[offset] if fake.response_pages is not None
                            else fake.polls(cid, n))
                    body = fake.responses_raw if fake.responses_raw is not None else \
                        json.dumps({"responses": rows}).encode()
                    self._send(fake.responses_code, body)
                else:
                    self._send(404, b"{}")

            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                ua = self.headers.get("User-Agent")
                fake.requests.append(("POST", self.path, ua))
                if self.path == "/login":
                    fake.logins += 1
                    self._send(200, b"{}")
                    return
                text = ""
                if fake.manifest_path and Path(fake.manifest_path).is_file():
                    text = Path(fake.manifest_path).read_text(encoding="utf-8")
                post = {"id": self.path.split("/")[3], "body": json.loads(raw), "ua": ua,
                        "manifest": text}
                with fake._lock:
                    fake.posts.append(post)
                    fake.first_post.set()
                    fake.inflight += 1
                    fake.max_inflight = max(fake.max_inflight, fake.inflight)
                mode = fake.execute_mode
                try:
                    if not mode:
                        code, body, delay = fake.execute(post) if fake.execute else \
                            (200, json.dumps({"command_id": "c-" + post["id"], "agents_reached": 1}).encode(), 0.0)
                        time.sleep(delay)
                finally:
                    # Before the client can see an answer: its next POST may arrive at once, and a
                    # count lowered after the answer would show two requests in flight (#11207).
                    with fake._lock:
                        fake.inflight -= 1
                if mode:
                    if mode == "rst":   # a TCP reset instead of an answer
                        self.request.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                                                struct.pack("ii", 1, 0))
                    self.request.close()
                    self.close_connection = True
                    return
                self._send(code, body, headers=fake.execute_headers)

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05},
                         daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def posted_ids(self):
        return [p["id"] for p in self.posts]


def definition(def_id, risk, *, plugin="p", required=(), properties=(), platforms=()):
    return {"id": def_id, "risk": risk, "plugin": plugin, "required": list(required),
            "properties": list(properties), "platforms": list(platforms)}


def write_content(tmp, defs):
    content = Path(tempfile.mkdtemp(prefix="yuzu_test_defs_", dir=tmp))
    for d in defs:
        props = "".join(f"      {p}: {{type: string}}\n" for p in d["properties"] or d["required"])
        lines = [
            "apiVersion: yuzu.io/v1alpha1", "kind: InstructionDefinition",
            "metadata:", f"  id: {json.dumps(d['id'])}", "spec:", "  type: action",
            f"  platforms: {json.dumps(d['platforms'])}", "  execution:",
            f"    plugin: {d['plugin']}", "    action: a",
        ]
        if props:
            lines += ["  parameters:", f"    required: {json.dumps(d['required'])}",
                      "    properties:"] + props.rstrip("\n").split("\n")
        safe_name = "".join(c if c.isalnum() or c in "._-" else "_" for c in d["id"])
        (content / f"{safe_name}.yaml").write_text("\n".join(lines) + "\n")
    table = Path(tmp) / "risk.json"
    table.write_text(json.dumps({"_overrides": {d["id"]: d["risk"] for d in defs}}))
    return content, table


class Result:
    def __init__(self, rc, out, err, summary, manifest):
        self.rc, self.out, self.err, self.summary, self.manifest = rc, out, err, summary, manifest

    def outcome(self, def_id):
        return next(o for o in self.summary["outcomes"] if o["id"] == def_id)

    def dispatch_lines(self):
        return [m for m in self.manifest if m.get("event") == "dispatch"]


class RunnerCase(unittest.TestCase):
    """Per-test fake server, temp dir, fast polling and stubbed test-runs DB writers."""

    def setUp(self):
        self.fake = FakeYuzu()
        self.addCleanup(self.fake.close)
        self._tmp = tempfile.TemporaryDirectory(prefix="yuzu_test_runner_")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.metrics = []
        for name, sink in (("db_record_timing", []), ("db_record_metric", self.metrics)):
            p = mock.patch.object(ir, name, lambda *a, _s=sink, **k: _s.append(a))
            p.start()
            self.addCleanup(p.stop)
        if threading.current_thread() is threading.main_thread():
            self.addCleanup(signal.signal, signal.SIGINT, signal.getsignal(signal.SIGINT))
            signal.signal(signal.SIGINT, signal.default_int_handler)
        ir._INTERRUPT.clear()
        quiet = contextlib.redirect_stdout(io.StringIO())   # exercise() prints "dispatching ..."
        quiet.__enter__()
        self.addCleanup(quiet.__exit__, None, None, None)
        for name, value in (("POLL_INTERVAL_S", 0.02), ("TARGETED_POLL_TIMEOUT_S", 3)):
            p = mock.patch.object(ir, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.fake.manifest_path = str(self.tmp / "manifest.jsonl")
        self._manifest_run = False   # set once a run_runner call has written the manifest

    def run_runner(self, defs, *, overrides=None, raw_overrides=None, risks=("destructive",),
                   targeted=True, extra=(), dashboard=None, poll_timeout="5", stdout=None,
                   with_manifest=True):
        content, table = write_content(self.tmp, defs)
        argv = ["--dashboard", dashboard or self.fake.url, "--password", "p",
                "--content-dir", str(content), "--risk-table", str(table),
                "--risks", *risks,
                "--output", str(self.tmp / "out.json")]
        if with_manifest:
            argv += ["--manifest", self.fake.manifest_path]
        if poll_timeout:
            argv += ["--poll-timeout", poll_timeout]
        if targeted:
            argv += ["--target-agent-id", AGENT, "--confirm-target", HOSTNAME, "--run-id", RUN_ID]
        if overrides is not None or raw_overrides is not None:
            path = self.tmp / "overrides.json"
            path.write_text(raw_overrides if raw_overrides is not None else json.dumps(overrides))
            argv += ["--params-override", str(path)]
        argv += list(extra)
        outfile = self.tmp / "out.json"
        if outfile.exists() and "--output" not in extra:
            outfile.unlink()   # a targeted run refuses an existing --output: one run per file
        mf0 = Path(self.fake.manifest_path)
        if self._manifest_run and with_manifest and mf0.is_file() and not mf0.is_symlink():
            mf0.unlink()       # nor does it reuse a manifest: one run per file, as for --output
        self._manifest_run = self._manifest_run or with_manifest
        out, err = stdout or io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = ir.main(argv)
        summary = json.loads(outfile.read_text()) if outfile.exists() else None
        mf = Path(self.fake.manifest_path)
        # is_file(): reading a FIFO planted at the manifest path would block this harness
        manifest = []
        if mf.is_file():   # a planted file (earlier run, hard link) holds text that is not ours
            for line in mf.read_text().splitlines():
                try:
                    manifest.append(json.loads(line))
                except ValueError:
                    pass
        return Result(rc, out.getvalue() if hasattr(out, "getvalue") else "", err.getvalue(),
                      summary, manifest)

    def settle(self):
        """Wait until nothing more can reach the fake: join the runner's pool workers (a worker
        that has exited can start no POST), then wait until the fake counts no request in progress.
        A handler may still be writing its answer then, which is harmless: _send ignores a closed
        socket and the handler threads are daemons.
        Event-driven: no grace sleep for a wrongly started POST to show up in."""
        deadline = time.monotonic() + 10
        for t in threading.enumerate():
            if t.name.startswith("ThreadPoolExecutor") and t is not threading.current_thread():
                t.join(max(0.0, deadline - time.monotonic()))
        while self.fake.inflight and time.monotonic() < deadline:
            time.sleep(0.02)

    def interrupt_after_posts(self, count):
        """A stand-in for concurrent.futures.wait that raises KeyboardInterrupt (Ctrl-C) once,
        after `count` execute POSTs have reached the server, then behaves normally."""
        real, state = ir.concurrent.futures.wait, {"raised": False}

        def wait(fs, timeout=None, return_when=ir.concurrent.futures.FIRST_COMPLETED):
            if not state["raised"]:
                deadline = time.monotonic() + 10
                while len(self.fake.posts) < count and time.monotonic() < deadline:
                    time.sleep(0.01)
                state["raised"] = True
                raise KeyboardInterrupt
            return real(fs, timeout=timeout, return_when=return_when)

        return mock.patch.object(ir.concurrent.futures, "wait", wait)


class NamedSkipBanner(RunnerCase):
    """The run says up front which runnable rows it will skip by name, and why."""

    def banner(self, env, overrides=None):
        defs = [definition("agent.http_client.get", "safe"),
                definition("device.network_actions.ping", "mutating")]
        base = {k: v for k, v in os.environ.items() if k != ir.SKIP_PRIVILEGED_ENV}
        with mock.patch.dict(os.environ, {**base, **env}, clear=True):
            return self.run_runner(defs, risks=("safe", "mutating"), targeted=False,
                                   overrides=overrides)

    def test_ids_and_reasons_are_printed_and_the_rows_skip(self):
        r = self.banner({})
        self.assertIn("1 runnable row(s) will be skipped by name", r.out)
        self.assertIn("agent.http_client.get: needs a public host", r.out)
        self.assertNotIn("device.network_actions.ping:", r.out)   # not skipped without the opt-in
        self.assertNotIn("=1 is set", r.err)

    def test_the_privileged_opt_in_is_announced_and_lists_its_rows(self):
        r = self.banner({ir.SKIP_PRIVILEGED_ENV: "1"})
        self.assertIn("2 runnable row(s) will be skipped by name", r.out)
        self.assertIn("device.network_actions.ping: ", r.out)
        self.assertIn(f"{ir.SKIP_PRIVILEGED_ENV}=1 is set", r.err)

    def test_an_override_for_a_skipped_row_is_reported_as_ignored(self):
        r = self.banner({}, overrides={"agent.http_client.get": {"url": "https://example.com/"}})
        self.assertIn("--params-override for agent.http_client.get is ignored", r.err)
        self.assertNotIn("agent.http_client.get", self.fake.posted_ids())


class OverrideGate(RunnerCase):
    DEFS = [definition("t.clear", "destructive", properties=["opt"]),
            definition("t.path", "destructive", required=["path", "mode"]),
            definition("t.other", "destructive", required=["a"], properties=["a", "b"])]

    def test_typod_id_dispatches_nothing_and_exits_2_before_login(self):
        r = self.run_runner(self.DEFS, overrides={"t.clea": {}})
        self.assertEqual(r.rc, 2)
        self.assertIn("covers its required parameters", r.err)
        self.assertEqual((self.fake.posts, self.fake.logins), ([], 0))

    def test_no_override_file_at_all_says_to_pass_one(self):
        r = self.run_runner(self.DEFS)
        self.assertEqual((r.rc, self.fake.posts, self.fake.logins), (2, [], 0))
        self.assertIn("pass --params-override FILE", r.err)

    def test_bad_override_file_exits_2_before_login(self):
        for label, raw in (("malformed", "{nope"), ("list", "[]"), ("string entry", '{"t.clear": 1}'),
                           ("duplicate top", '{"t.clear": {}, "t.clear": {}}'),
                           ("duplicate nested", '{"t.clear": {"a": "1", "a": "2"}}')):
            with self.subTest(label):
                r = self.run_runner(self.DEFS, raw_overrides=raw)
                self.assertEqual((r.rc, self.fake.posts, self.fake.logins), (2, [], 0))
                self.assertIn("--params-override", r.err)

    def test_bad_override_on_an_untargeted_run_also_exits_2(self):
        r = self.run_runner([definition("t.safe", "safe")], risks=("safe",), targeted=False,
                            raw_overrides="{nope")
        self.assertEqual((r.rc, self.fake.posts, self.fake.logins), (2, [], 0))

    def test_only_strings_and_integers_are_accepted_as_values(self):
        for label, value in (("null", None), ("bool", True), ("false", False), ("list", ["a"]),
                             ("dict", {"a": 1}), ("float", 1.5)):
            with self.subTest(label):
                r = self.run_runner(self.DEFS, overrides={"t.clear": {"opt": value}})
                self.assertEqual((r.rc, self.fake.posts, self.fake.logins), (2, [], 0))
                self.assertIn("'t.clear'", r.err)
                self.assertIn("'opt'", r.err)
        r = self.run_runner(self.DEFS, overrides={"t.other": {"a": 7}, "t.clear": {"opt": "true"}})
        self.assertEqual(r.rc, 0, r.err)
        self.assertEqual(next(p for p in self.fake.posts if p["id"] == "t.other")["body"]["params"],
                         {"a": "7"})

    def test_underscore_keys_are_ignored(self):
        r = self.run_runner(self.DEFS, overrides={"_comment": 5, "t.clear": {}})
        self.assertEqual(r.rc, 0, r.err)
        self.assertEqual(self.fake.posted_ids(), ["t.clear"])

    def test_missing_override_file_exits_2_before_login(self):
        r = self.run_runner(self.DEFS, extra=["--params-override", str(self.tmp / "absent.json")])
        self.assertEqual((r.rc, self.fake.posts, self.fake.logins), (2, [], 0))
        self.assertIn("--params-override", r.err)

    def test_gate_matrix_in_one_run(self):
        r = self.run_runner(self.DEFS, overrides={
            "t.clear": {},                  # parameterless: {} is a real entry
            "t.path": {"path": "/x"},       # lacks 'mode'
            "t.other": {"a": "1"},          # covers the required 'a' only
            "t.not_a_definition": {"zz": "1"},
        })
        self.assertEqual(r.rc, 0, r.err)
        by_id = {p["id"]: p for p in self.fake.posts}
        self.assertEqual(sorted(by_id), ["t.clear", "t.other"])
        # {} is the whole params object even though the definition declares an optional 'opt'
        self.assertEqual(by_id["t.clear"]["body"], {"params": {}, "agent_ids": [AGENT]})
        # replaced, never merged: no synthesised value for the optional sibling 'b'
        self.assertEqual(by_id["t.other"]["body"], {"params": {"a": "1"}, "agent_ids": [AGENT]})
        skipped = r.outcome("t.path")
        self.assertEqual(skipped["status"], "skip")
        self.assertIn("lacks required", skipped["note"])
        self.assertFalse(skipped["dispatched"])
        self.assertIn("warning: override for t.path skipped", r.err)  # not only under --verbose

    def test_empty_entry_for_a_definition_with_required_params_is_skipped(self):
        r = self.run_runner(self.DEFS, overrides={"t.clear": {}, "t.path": {}})
        self.assertEqual(self.fake.posted_ids(), ["t.clear"])
        self.assertEqual(r.outcome("t.path")["status"], "skip")

    def test_no_entry_is_skipped_with_a_note(self):
        r = self.run_runner(self.DEFS, overrides={"t.clear": {}})
        self.assertEqual(self.fake.posted_ids(), ["t.clear"])
        self.assertIn("no --params-override entry", r.outcome("t.other")["note"])

    def test_safe_definitions_keep_synthesised_params_and_get_no_target(self):
        defs = [definition("t.safe", "safe", required=["host"]), definition("t.clear", "destructive")]
        r = self.run_runner(defs, risks=("safe", "destructive"), overrides={"t.clear": {}})
        self.assertEqual(r.rc, 0, r.err)
        safe = next(p for p in self.fake.posts if p["id"] == "t.safe")
        self.assertEqual(safe["body"], {"params": {"host": "127.0.0.1"}})
        self.assertIn("mixed run: the safe and mutating definitions in this run are still sent to "
                      "EVERY agent", r.err)

    def test_target_flags_with_no_targeted_class_are_ignored_with_a_warning(self):
        r = self.run_runner([definition("t.safe", "safe")], risks=("safe",))   # target flags given
        self.assertEqual(r.rc, 0, r.err)
        self.assertIn("they are ignored", r.err)
        self.assertEqual([p["body"].get("agent_ids") for p in self.fake.posts], [None])

    def test_each_target_flag_alone_draws_the_ignored_warning(self):
        for flags in (["--target-agent-id", AGENT], ["--confirm-target", HOSTNAME], ["--allow-remote"]):
            with self.subTest(flags=flags):
                r = self.run_runner([definition("t.safe", "safe")], risks=("safe",), targeted=False,
                                    extra=flags)
                self.assertEqual(r.rc, 0, r.err)
                self.assertIn("they are ignored", r.err)

    def test_no_warning_without_target_flags_on_an_untargeted_run(self):
        r = self.run_runner([definition("t.safe", "safe")], risks=("safe",), targeted=False)
        self.assertEqual(r.rc, 0, r.err)
        self.assertNotIn("ignored", r.err)

    def test_server_rows_are_skipped_even_with_an_override(self):
        defs = [definition("server.x", "destructive", plugin="server_internal"),
                definition("t.clear", "destructive")]
        r = self.run_runner(defs, overrides={"server.x": {}, "t.clear": {}})
        self.assertEqual(self.fake.posted_ids(), ["t.clear"])
        self.assertIn("server-internal: never dispatched with a target",
                      r.outcome("server.x")["note"])

    def test_run_id_is_validated_before_login(self):
        for bad in ("../x", "-lead", "a b", "x" * 65, "a/b"):
            with self.subTest(bad):
                r = self.run_runner([definition("t.safe", "safe")], risks=("safe",), targeted=False,
                                    extra=[f"--run-id={bad}"])
                self.assertEqual((r.rc, self.fake.logins), (2, 0))
                self.assertIn("--run-id must match", r.err)


class Attribution(RunnerCase):
    def test_manifest_line_exists_before_each_post_and_requests_are_attributed(self):
        defs = [definition(f"t.d{i}", "destructive") for i in range(3)]
        r = self.run_runner(defs, overrides={d["id"]: {} for d in defs}, extra=["--parallelism", "4"])
        self.assertEqual(r.rc, 0, r.err)
        self.assertEqual(len(self.fake.posts), 3)
        for post in self.fake.posts:
            seen = [json.loads(line) for line in post["manifest"].splitlines()]
            self.assertIn(post["id"], [m.get("id") for m in seen], "manifest line must precede the POST")
        for m in r.dispatch_lines():
            self.assertEqual((m["run_id"], m["target_agent_id"], m["risk"], m["params"]),
                             (RUN_ID, AGENT, "destructive", {}))
            self.assertRegex(m["ts"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual({ua for _, _, ua in self.fake.requests}, {f"yuzu-instructions-runner/{RUN_ID}"})

    def test_manifest_starts_with_a_run_start_line_without_credentials(self):
        self.assertEqual(ir.redact_url("http://admin:s3cret@127.0.0.1:8080/x?y=1"),
                         "http://127.0.0.1:8080/x")
        r = self.run_runner([definition("t.clear", "destructive")], overrides={"t.clear": {}})
        first = r.manifest[0]
        self.assertEqual((first["event"], first["hostname"], first["os"], first["agent_version"],
                          first["target_agent_id"], first["run_id"]),
                         ("run-start", HOSTNAME, "linux", "9.9.9", AGENT, RUN_ID))
        self.assertEqual(first["dashboard"], self.fake.url)
        self.assertNotIn("--password", Path(self.fake.manifest_path).read_text())

    @unittest.skipIf(sys.platform == "win32", "POSIX file modes")
    def test_manifest_is_owner_only(self):
        self.run_runner([definition("t.clear", "destructive")], overrides={"t.clear": {}})
        self.assertEqual(stat.S_IMODE(os.stat(self.fake.manifest_path).st_mode), 0o600)

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW") and hasattr(os, "symlink"), "needs O_NOFOLLOW")
    def test_manifest_refuses_a_symlink(self):
        target = self.tmp / "elsewhere.txt"
        target.write_text("")
        os.symlink(target, self.fake.manifest_path)
        r = self.run_runner([definition("t.clear", "destructive")], overrides={"t.clear": {}})
        self.assertEqual((r.rc, self.fake.posts), (2, []))
        self.assertIn("already exists", r.err)
        self.assertEqual(target.read_text(), "")

    def test_manifest_refuses_an_existing_file_and_leaves_it_alone(self):
        Path(self.fake.manifest_path).write_text("earlier run\n")
        r = self.run_runner([definition("t.clear", "destructive")], overrides={"t.clear": {}})
        self.assertEqual((r.rc, self.fake.posts), (2, []))
        self.assertIn("already exists", r.err)
        self.assertIn("--run-id", r.err)
        self.assertEqual(Path(self.fake.manifest_path).read_text(), "earlier run\n")

    def test_manifest_refuses_a_hard_link_to_another_file(self):
        other = self.tmp / "other.txt"
        other.write_text("keep\n")
        os.link(other, self.fake.manifest_path)
        r = self.run_runner([definition("t.clear", "destructive")], overrides={"t.clear": {}})
        self.assertEqual((r.rc, self.fake.posts), (2, []))
        self.assertEqual(other.read_text(), "keep\n")

    @unittest.skipIf(sys.platform == "win32", "no FIFOs")
    def test_manifest_refuses_a_fifo_without_blocking(self):
        os.mkfifo(self.fake.manifest_path)
        # A non-blocking reader keeps a regression (no O_EXCL) a failing assertion instead of a
        # hang: with no reader, an O_APPEND open of a FIFO blocks forever.
        reader = os.open(self.fake.manifest_path, os.O_RDONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, reader)
        r = self.run_runner([definition("t.clear", "destructive")], overrides={"t.clear": {}})
        self.assertEqual((r.rc, self.fake.posts), (2, []))
        self.assertIn("already exists", r.err)

    def test_a_manifest_whose_run_start_cannot_be_written_leaves_no_stub_behind(self):
        with mock.patch.object(ir.Manifest, "start", side_effect=OSError("disk full")):
            r = self.run_runner([definition("t.clear", "destructive")], overrides={"t.clear": {}})
        self.assertEqual((r.rc, self.fake.posts), (2, []))
        self.assertIn("cannot open the manifest", r.err)
        self.assertFalse(Path(self.fake.manifest_path).exists(), "an empty stub would block the retry")
        self._manifest_run = False   # the harness must not clear a stub for us
        retry = self.run_runner([definition("t.clear", "destructive")], overrides={"t.clear": {}})
        self.assertEqual(retry.rc, 0, retry.err)

    def test_a_bug_while_run_start_is_written_also_leaves_no_stub(self):
        with mock.patch.object(ir.Manifest, "start", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                self.run_runner([definition("t.clear", "destructive")], overrides={"t.clear": {}})
        self.assertFalse(Path(self.fake.manifest_path).exists())

    def test_discard_removes_the_file_this_run_created(self):
        mine = ir.Manifest(self.tmp / "mine.jsonl", "r")
        mine.discard()
        self.assertFalse((self.tmp / "mine.jsonl").exists())

    @unittest.skipIf(sys.platform == "win32",
                     "Windows refuses to replace a file that is held open, so the swap cannot happen")
    def test_discard_leaves_a_file_swapped_in_at_the_path_alone(self):
        swapped = ir.Manifest(self.tmp / "swapped.jsonl", "r")
        other = self.tmp / "other.txt"
        other.write_text("not ours\n")
        os.replace(other, self.tmp / "swapped.jsonl")   # someone else's file now sits at the path
        swapped.discard()
        self.assertEqual((self.tmp / "swapped.jsonl").read_text(), "not ours\n")

    def test_a_manifest_write_failure_means_no_post(self):
        with mock.patch.object(ir.Manifest, "record", side_effect=OSError("disk full")):
            r = self.run_runner([definition("t.clear", "destructive")], overrides={"t.clear": {}})
        self.assertEqual(self.fake.posts, [])
        self.assertEqual(r.rc, 1)
        self.assertIn("manifest:", r.outcome("t.clear")["note"])

    def test_closing_the_manifest_never_raises(self):
        m = ir.Manifest(self.tmp / "m.jsonl", "r")

        class Broken:
            def close(self):
                raise OSError("EIO")

        m._fh.close()
        m._fh = Broken()
        m.close()

    def test_targeted_definitions_run_one_at_a_time(self):
        defs = [definition(f"t.d{i}", "destructive") for i in range(4)]
        self.fake.execute = lambda post: (200, json.dumps({"command_id": "c", "agents_reached": 1}).encode(), 0.1)
        r = self.run_runner(defs, overrides={d["id"]: {} for d in defs}, extra=["--parallelism", "4"])
        self.assertEqual(r.rc, 0, r.err)
        self.assertEqual(self.fake.max_inflight, 1)
        self.assertIn("one at a time", r.out)

    def test_banner_summary_tally_and_metric(self):
        defs = [definition("t.clear", "destructive"), definition("t.path", "destructive", required=["p"]),
                definition("t.appr", "destructive")]
        self.fake.execute = lambda post: (202, b'{"status": "pending_approval", "approval_id": "a1"}', 0) \
            if post["id"] == "t.appr" else (200, json.dumps({"command_id": "c", "agents_reached": 1}).encode(), 0)
        r = self.run_runner(defs, overrides={"t.clear": {}, "t.appr": {}})
        self.assertIn("TARGETED RUN target=agent-under-test host=Box-1 os=linux version=9.9.9", r.out)
        self.assertIn("covered=2 skipped=1", r.out)
        # a 202 is not a dispatch: nothing ran
        self.assertIn("1 dispatched, 0 dispatch_unknown, 1 pending_approval (not executed), "
                      "1 skipped, 0 failed", r.out)
        s = r.summary
        self.assertEqual((s["target_agent_id"], s["dashboard"], s["user"], s["skipped"], s["manifest"],
                          s["risks"], s["dispatched"]),
                         (AGENT, self.fake.url, "admin", 1, self.fake.manifest_path, ["destructive"], 1))
        self.assertEqual([a[3] for a in self.metrics if a[2] == "instructions_targeted_dispatched"], [1])
        self.assertFalse(r.outcome("t.appr")["dispatched"])

    def test_agent_reported_strings_are_escaped(self):
        evil = "Box\x1b[31m\n-1"
        self.fake.agents = [dict(self.fake.agents[0], hostname=evil, agent_version="1\x07")]
        r = self.run_runner([definition("t.clear", "destructive")], overrides={"t.clear": {}},
                            targeted=False, extra=["--target-agent-id", AGENT, "--confirm-target", evil,
                                                   "--run-id", RUN_ID])
        self.assertEqual(r.rc, 0, r.err)
        self.assertNotIn("\x1b", r.out + r.err)
        self.assertNotIn("\x07", r.out + r.err)
        self.assertIn("Box\\x1b[31m\\x0a-1", r.out)

    def test_error_text_from_the_server_is_escaped(self):
        self.assertEqual(ir.error_message({"error": {"message": "a\x1bb\nc"}}), "a\\x1bb\\x0ac")
        self.fake.execute = lambda post: (400, json.dumps(
            {"error": {"code": 400, "message": "bad\x1b[2Jthing\r\nFORGED"}}).encode(), 0)
        r = self.run_runner([definition("t.clear", "destructive")], overrides={"t.clear": {}})
        self.assertNotIn("\x1b", r.out + r.err)
        self.assertEqual(r.rc, 1)
        self.assertNotIn("\r", r.out + r.err)

    def test_a_target_with_padding_is_sent_stripped(self):
        r = self.run_runner([definition("t.clear", "destructive")], overrides={"t.clear": {}},
                            targeted=False, extra=["--target-agent-id", f"  {AGENT} ",
                                                   "--confirm-target", HOSTNAME, "--run-id", RUN_ID])
        self.assertEqual(r.rc, 0, r.err)
        self.assertEqual(self.fake.posts[0]["body"]["agent_ids"], [AGENT])

    def test_a_targeted_run_without_run_id_exits_2(self):
        r = self.run_runner([definition("t.clear", "destructive")], overrides={"t.clear": {}},
                            targeted=False, extra=["--target-agent-id", AGENT,
                                                   "--confirm-target", HOSTNAME])
        self.assertEqual((r.rc, self.fake.posts, self.fake.logins), (2, [], 0))
        self.assertIn("--run-id", r.err)

    def test_three_consecutive_auth_failures_stop_the_run(self):
        defs = [definition(f"t.d{i}", "destructive") for i in range(6)]
        self.fake.execute = lambda post: (401, b'{"error": {"code": 401, "message": "no session"}}', 0)
        r = self.run_runner(defs, overrides={d["id"]: {} for d in defs})
        self.assertEqual(r.rc, 1)
        self.assertEqual(len(self.fake.posts), 3)
        self.assertIn("consecutive HTTP 401/403", r.err)
        self.assertEqual(sum(1 for o in r.summary["outcomes"] if o["status"] == "skip"), 3)
        self.assertEqual(r.summary["dispatched"], 0)  # the server accepted none of them


class Preflight(RunnerCase):
    DEFS = [definition("t.clear", "destructive")]
    OV = {"t.clear": {}}

    def refused(self, r):
        self.assertEqual(r.rc, 2, r.err)
        self.assertEqual(self.fake.posts, [])
        self.assertFalse(Path(self.fake.manifest_path).exists(), "no manifest for a refused run")

    def run_confirm(self, confirm, target=AGENT):
        return self.run_runner(self.DEFS, overrides=self.OV, targeted=False,
                               extra=["--target-agent-id", target, "--confirm-target", confirm,
                                      "--run-id", RUN_ID])

    def test_unknown_id(self):
        self.fake.agents = [dict(self.fake.agents[0], agent_id="someone-else")]
        self.refused(self.run_runner(self.DEFS, overrides=self.OV))

    def test_hostname_mismatch_including_substrings_in_both_directions(self):
        for confirm in ("Other-Box", "Box", "Box-1-extra", "-1"):
            with self.subTest(confirm):
                self.refused(self.run_confirm(confirm))
                self.assertIn("does not match", self.run_confirm(confirm).err)

    def test_agent_id_is_matched_exactly(self):
        self.fake.agents = [
            {"agent_id": "a10", "hostname": "Host-A10", "os": "linux", "agent_version": "1"},
            {"agent_id": "a1", "hostname": "Host-A1", "os": "linux", "agent_version": "1"}]
        self.fake.polls = lambda cid, n: [row(agent_id="a1")]
        r = self.run_confirm("Host-A1", target="a1")
        self.assertEqual(r.rc, 0, r.err)
        self.assertEqual(self.fake.posts[0]["body"]["agent_ids"], ["a1"])
        self.fake.posts.clear()
        self.refused_substring = self.run_confirm("Host-A10", target="a1")
        self.assertEqual(self.refused_substring.rc, 2)
        self.assertEqual(self.fake.posts, [])

    def test_missing_confirm_target(self):
        r = self.run_runner(self.DEFS, overrides=self.OV, targeted=False,
                            extra=["--target-agent-id", AGENT, "--run-id", RUN_ID])
        self.refused(r)
        self.assertEqual(self.fake.logins, 0)

    def test_unreadable_endpoint_surfaces_the_a4_message_and_permission(self):
        self.fake.agents_code = 403
        self.fake.agents_raw = json.dumps({"error": {"code": 403, "message": "denied",
                                                     "permission": "Zed:Read"}}).encode()
        r = self.run_runner(self.DEFS, overrides=self.OV)
        self.refused(r)
        self.assertIn("HTTP 403", r.err)
        self.assertIn("denied", r.err)
        self.assertIn("(needs Zed:Read)", r.err)
        self.assertIn("Infrastructure:Read", r.err)

    def test_non_list_agent_body_is_refused(self):
        self.fake.agents_raw = b'{"agents": "nope"}'
        self.refused(self.run_runner(self.DEFS, overrides=self.OV))

    def test_confirmation_is_case_insensitive_and_posts(self):
        r = self.run_confirm(HOSTNAME.upper())
        self.assertEqual(r.rc, 0, r.err)
        self.assertEqual(self.fake.posted_ids(), ["t.clear"])

    def test_platform_skip_uses_the_targets_os(self):
        self.fake.agents = [dict(self.fake.agents[0], os="windows")]
        defs = [definition("t.win", "destructive", platforms=["windows"]),
                definition("t.nix", "destructive", platforms=["linux"])]
        r = self.run_runner(defs, overrides={"t.win": {}, "t.nix": {}})
        self.assertEqual(self.fake.posted_ids(), ["t.win"])
        self.assertIn("target os=windows", r.outcome("t.nix")["note"])
        self.assertIn("warning: override for t.nix skipped", r.err)

    def test_nothing_eligible_on_the_targets_os_exits_2_without_a_manifest(self):
        defs = [definition("t.win", "destructive", platforms=["windows"]),
                definition("t.win2", "forensic", platforms=["windows"])]
        r = self.run_runner(defs, risks=("destructive", "forensic"),
                            overrides={"t.win": {}, "t.win2": {}})
        self.refused(r)
        self.assertIn("eligible on the target", r.err)
        self.assertIn("os=linux", r.err)


class ProxyBypass(RunnerCase):
    def test_opener_has_no_proxy_handler_even_with_a_proxy_environment(self):
        # ProxyHandler({}) registers no protocol methods, so it is not kept in `handlers`; what
        # it does is stop build_opener adding the default one, which would read these variables.
        with mock.patch.dict(os.environ, {"http_proxy": "http://127.0.0.1:9", "HTTP_PROXY":
                                          "http://127.0.0.1:9"}):
            opener = ir.YuzuClient("http://127.0.0.1:1").opener
        self.assertEqual([h for h in opener.handlers
                          if isinstance(h, ir.urllib.request.ProxyHandler)], [])

    def test_proxy_environment_is_never_used(self):
        proxy = socket.socket()
        proxy.bind(("127.0.0.1", 0))
        proxy.listen(5)
        proxy.settimeout(0.2)
        self.addCleanup(proxy.close)
        url = f"http://127.0.0.1:{proxy.getsockname()[1]}"
        env = {k: url for k in ("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY")}
        env.update({"no_proxy": "", "NO_PROXY": ""})
        with mock.patch.dict(os.environ, env):
            r = self.run_runner([definition("t.safe", "safe")], risks=("safe",), targeted=False)
        self.assertEqual(r.rc, 0, r.err)
        self.assertGreater(len(self.fake.requests), 0)
        with self.assertRaises(socket.timeout):
            proxy.accept()


class ErrorsAndAbort(RunnerCase):
    DEFS = [definition(f"t.d{i}", "destructive") for i in range(3)]
    OV = {f"t.d{i}": {} for i in range(3)}

    def test_an_unreadable_200_body_is_dispatch_unknown_and_stops_the_run(self):
        for label, body in (("html", b"<html>proxy</html>"), ("non-object", b"[1, 2]")):
            with self.subTest(label):
                self.fake.posts.clear()
                self.fake.execute = lambda post, body=body: (200, body, 0.0)
                r = self.run_runner(self.DEFS, overrides=self.OV)
                self.assertEqual(r.rc, 1)
                first = r.outcome("t.d0")
                self.assertEqual((first["status"], first["dispatch_unknown"]), ("error", True))
                self.assertTrue(first["note"].startswith("dispatch_unknown: the request may have "
                                                         "reached the server"))
                self.assertEqual([r.outcome(f"t.d{i}")["status"] for i in (1, 2)], ["skip", "skip"])
                self.assertIn("stopped: previous dispatch outcome unknown", r.outcome("t.d1")["note"])
                self.assertEqual(len(self.fake.posts), 1)

    def test_a_stalled_dispatch_times_out_into_an_error_outcome(self):
        self.fake.execute = lambda post: (200, b"{}", 2.0 if post["id"] == "t.d0" else 0.0)
        with mock.patch.object(ir, "DEFAULT_DISPATCH_TIMEOUT_S", 1):
            r = self.run_runner(self.DEFS, overrides=self.OV)
        self.assertEqual(r.rc, 1)
        self.assertEqual(r.outcome("t.d0")["status"], "error")
        self.assertEqual(len(r.summary["outcomes"]), 3)

    def test_a_poll_that_returns_html_is_reported_not_raised(self):
        self.fake.responses_raw = b"<html>"
        r = self.run_runner([self.DEFS[0]], overrides=self.OV, extra=["--poll-timeout", "1"])
        self.assertEqual(r.rc, 1)
        out = r.outcome("t.d0")
        self.assertEqual(out["status"], "fail")  # an answer-less dispatch, not a runner crash
        self.assertIn("poll failed", out["note"])
        self.assertIn("JSONDecodeError", out["note"])
        self.assertNotIn("still running", out["note"])

    def test_a_poll_that_returns_html_on_a_safe_row_is_reported_not_raised(self):
        self.fake.responses_raw = b"<html>"
        r = self.run_runner([definition("t.safe", "safe")], risks=("safe",), targeted=False,
                            extra=["--poll-timeout", "1"])
        out = r.outcome("t.safe")
        self.assertEqual(out["status"], "fail")
        self.assertIn("JSONDecodeError", out["note"])

    def test_a_future_that_raises_is_an_error_outcome_and_the_rest_still_run(self):
        real = ir._exercise

        def boom(client, defn, *a, **k):
            if defn.id == "t.d1":
                raise RuntimeError("kaput")
            return real(client, defn, *a, **k)

        with mock.patch.object(ir, "_exercise", boom):
            r = self.run_runner(self.DEFS, overrides=self.OV)
        self.assertEqual(r.rc, 1)
        self.assertEqual(r.outcome("t.d1")["status"], "error")
        self.assertIn("RuntimeError", r.outcome("t.d1")["note"])
        self.assertEqual(self.fake.posted_ids(), ["t.d0", "t.d2"])

    def slow_posts(self, delay=0.4):
        self.fake.execute = lambda post: (200, json.dumps({"command_id": "c", "agents_reached": 1}).encode(), delay)

    def test_interrupt_stops_dispatch_and_keeps_the_record(self):
        defs = [definition(f"t.q{i}", "destructive") for i in range(12)]
        self.slow_posts()
        with self.interrupt_after_posts(2):
            r = self.run_runner(defs, overrides={d["id"]: {} for d in defs})
        self.settle()  # an in-flight POST finishes; nothing queued behind it may start
        self.assertEqual(r.rc, 130)
        self.assertEqual(len(self.fake.posts), 2)
        self.assertEqual(r.summary["aborted"], "SIGINT")
        self.assertEqual(len(r.summary["outcomes"]), 12)   # the tally reconciles with the 12 selected
        self.assertTrue(all(o["note"].startswith("not started: SIGINT")
                            for o in r.summary["outcomes"] if o["status"] == "skip"))
        self.assertIn("records attempts, not outcomes", r.err)
        self.assertIn(self.fake.manifest_path, r.err)
        self.assertIn("to resume, rename the manifest and --output", r.err)
        self.assertEqual(len(r.dispatch_lines()), 2)

    def test_untargeted_interrupt_is_stopped_by_cancel_futures_alone(self):
        defs = [definition(f"t.s{i}", "safe") for i in range(12)]
        self.slow_posts()
        with self.interrupt_after_posts(2), mock.patch.object(ir.RunControl, "request_stop"):
            r = self.run_runner(defs, risks=("safe",), targeted=False, extra=["--parallelism", "1"])
        self.settle()
        self.assertEqual((r.rc, len(self.fake.posts)), (130, 2))
        self.assertNotIn("rename the manifest", r.err)   # an untargeted run has no manifest

    def test_the_stop_flag_alone_stops_new_dispatch(self):
        defs = [definition(f"t.s{i}", "safe") for i in range(12)]
        self.slow_posts()
        real = ir.concurrent.futures.ThreadPoolExecutor.shutdown

        def no_cancel(self_, wait=True, *, cancel_futures=False):
            return real(self_, wait=False)

        with self.interrupt_after_posts(2), \
                mock.patch.object(ir.concurrent.futures.ThreadPoolExecutor, "shutdown", no_cancel):
            r = self.run_runner(defs, risks=("safe",), targeted=False, extra=["--parallelism", "1"])
        self.settle()
        self.assertEqual((r.rc, len(self.fake.posts)), (130, 2))

    def test_exercise_starts_nothing_once_stop_is_set(self):
        class Never:
            def execute_instruction(self, *a, **k):
                raise AssertionError("POST after stop")

        control = ir.RunControl()
        control.request_stop()
        for risk in ("safe", "destructive"):
            d = ir.Definition(id="g", plugin="p", action="a", type="action", platforms=[],
                              parameters={}, result_columns=[], approval_mode="auto", risk=risk,
                              file="g.yaml")
            out = ir.exercise(Never(), d, {"g": {}}, 5, AGENT, "linux", NullManifest(), control)
            self.assertEqual(out.status, "skip")
            self.assertEqual(out.note, "aborted before dispatch")

    def test_the_main_wait_is_timed_so_an_interrupt_can_land_on_windows(self):
        calls, real = [], ir.concurrent.futures.wait

        def spy(fs, timeout=None, return_when=ir.concurrent.futures.ALL_COMPLETED):
            calls.append(timeout)
            return real(fs, timeout=timeout, return_when=return_when)

        with mock.patch.object(ir.concurrent.futures, "wait", spy):
            self.run_runner(self.DEFS, overrides=self.OV)
        self.assertTrue(calls)
        self.assertTrue(all(t is not None and t <= 1 for t in calls), calls)

    def test_a_stop_during_polling_reports_the_dispatch_as_in_flight(self):
        control = ir.RunControl()

        class Client:
            def execute_instruction(self, *a, **k):
                return 200, {"command_id": "c", "agents_reached": 1}

            def get_responses(self, command_id):
                control.request_stop()
                return {"responses": [row(status=RUNNING)]}

        d = ir.Definition(id="g", plugin="p", action="a", type="action", platforms=[], parameters={},
                          result_columns=[], approval_mode="auto", risk="destructive", file="g.yaml")
        with mock.patch.object(ir, "POLL_INTERVAL_S", 0.01):
            out = ir.exercise(Client(), d, {"g": {}}, 5, AGENT, "linux", NullManifest(), control)
        self.assertEqual((out.status, out.dispatched), ("error", True))
        self.assertIn("in_flight_unknown", out.note)

    def test_an_interrupt_during_a_stalled_dispatch_reports_it_as_in_flight(self):
        defs = [definition(f"t.q{i}", "destructive") for i in range(3)]
        self.fake.execute = lambda post: (200, json.dumps({"command_id": "c", "agents_reached": 1}).encode(), 1.6)
        with self.interrupt_after_posts(1):
            r = self.run_runner(defs, overrides={d["id"]: {} for d in defs})
        self.assertEqual(r.rc, 130)
        out = r.outcome("t.q0")
        self.assertEqual((out["status"], out["dispatched"]), ("error", True))
        self.assertIn("in_flight_unknown", out["note"])
        self.assertIn("in_flight_unknown", r.out)
        self.assertEqual(r.summary["dispatched"], 1)
        self.assertEqual([a[3] for a in self.metrics if a[2] == "instructions_targeted_dispatched"], [1])
        self.assertEqual(len(self.fake.posts), 1)
        self.settle()  # let the stalled handler finish its delay before the fake closes

    @unittest.skipIf(sys.platform == "win32", "os.kill(SIGTERM) terminates a Windows process")
    @unittest.skipUnless(threading.current_thread() is threading.main_thread(), "signals need the main thread")
    def test_sigterm_takes_the_same_path_as_ctrl_c(self):
        self.fake.execute = lambda post: (200, json.dumps({"command_id": "c", "agents_reached": 1}).encode(), 1.6)
        # A no-op baseline: if main() installed nothing, the SIGTERM below is swallowed and the
        # assertions fail, instead of the signal killing the test process.
        self.addCleanup(signal.signal, signal.SIGTERM, signal.getsignal(signal.SIGTERM))
        signal.signal(signal.SIGTERM, lambda signum, frame: None)
        before = signal.getsignal(signal.SIGTERM)

        def send():
            if self.fake.first_post.wait(10):   # the dispatch is in flight: the signal lands mid-run
                os.kill(os.getpid(), signal.SIGTERM)

        sender = threading.Thread(target=send)
        sender.start()
        self.addCleanup(sender.join)
        r = self.run_runner(self.DEFS, overrides=self.OV)
        self.assertEqual(r.rc, 130)
        self.assertEqual(r.summary["aborted"], "SIGTERM")
        self.assertEqual(signal.getsignal(signal.SIGTERM), before)
        self.settle()


class NullManifest:
    path = "null.manifest"

    def record(self, *a, **k):
        pass

    def accepted(self, *a, **k):
        pass


class PollAndTransport(RunnerCase):
    DEFS = [definition(f"t.d{i}", "destructive") for i in range(4)]
    OV = {f"t.d{i}": {} for i in range(4)}

    def test_refused_polls_are_reported_as_poll_failed_and_stop_the_run(self):
        self.fake.responses_code = 403
        self.fake.responses_raw = b'{"error": {"code": 403, "message": "no"}}'
        r = self.run_runner(self.DEFS, overrides=self.OV)
        out = r.outcome("t.d0")
        self.assertEqual(out["status"], "fail")
        self.assertIn("poll failed", out["note"])
        self.assertIn("403", out["note"])
        self.assertIn("the action may or may not have run", out["note"])
        self.assertNotIn("still running", out["note"])
        self.assertEqual((r.rc, len(self.fake.posts)), (1, 1))
        self.assertIn("targeted polls refused", r.err)
        self.assertIn("stopped: responses cannot be read", r.outcome("t.d1")["note"])

    def test_no_rows_ever_is_its_own_note(self):
        self.fake.polls = lambda cid, n: []
        r = self.run_runner(self.DEFS[:1], overrides=self.OV, extra=["--poll-timeout", "1"])
        note = r.outcome("t.d0")["note"]
        self.assertIn("no response rows within 1s (--poll-timeout)", note)
        self.assertNotIn("still running", note)
        self.assertNotIn("poll failed", note)

    def test_a_row_still_running_stops_the_run_and_skips_the_rest(self):
        self.fake.polls = lambda cid, n: [row(status=RUNNING, output="part")]
        r = self.run_runner(self.DEFS, overrides=self.OV, extra=["--poll-timeout", "1"])
        self.assertEqual(r.rc, 1)
        self.assertEqual(self.fake.posted_ids(), ["t.d0"])
        self.assertIn("still running after 1s (--poll-timeout)", r.outcome("t.d0")["note"])
        for i in (1, 2, 3):
            out = r.outcome(f"t.d{i}")
            self.assertEqual(out["status"], "skip")
            self.assertEqual(out["note"], "stopped: previous row still running")
        self.assertIn("3 skipped", r.out)

    def test_poll_refusal_counter_resets_and_ignores_transport_failures(self):
        c = ir.RunControl()
        for refused in (True, True, False, True, True, None):
            self.assertFalse(c.note_poll(refused))
        self.assertFalse(c.stop.is_set())
        self.assertTrue(c.note_poll(True))
        self.assertTrue(c.stop.is_set())
        self.assertEqual(c.skip_note, "stopped: responses cannot be read")

    def test_the_targeted_poll_timeout_default_is_longer_and_an_explicit_value_wins(self):
        seen = []
        real = ir.exercise

        def spy(*a, **k):
            seen.append((a[3], a[8]))
            return real(*a, **k)

        for poll, want in ((None, (30, ir.TARGETED_POLL_TIMEOUT_S)), ("7", (7, 7))):
            seen.clear()
            with mock.patch.object(ir, "exercise", spy):
                self.run_runner(self.DEFS[:1], overrides=self.OV, poll_timeout=poll)
            self.assertEqual(seen[0], want)

    def sends(self, exc, defn_risk="destructive"):
        class Client:
            def execute_instruction(self, *a, **k):
                raise exc

        d = ir.Definition(id="g", plugin="p", action="a", type="action", platforms=[], parameters={},
                          result_columns=[], approval_mode="auto", risk=defn_risk, file="g.yaml")
        control = ir.RunControl()
        out = ir.exercise(Client(), d, {"g": {}}, 5, AGENT, "linux", NullManifest(), control)
        return out, control

    def test_transport_failure_after_send_is_dispatch_unknown(self):
        for exc in (socket.timeout("timed out"), ConnectionResetError("reset"),
                    ir.urllib.error.URLError(socket.timeout("t")), ir.http.client.RemoteDisconnected("x"),
                    ir.http.client.IncompleteRead(b""), ir.http.client.HTTPException("x"),
                    ValueError("bad body"), TypeError("bug"), RuntimeError("x"),
                    RecursionError("deep"), MemoryError("oom"), KeyError("k"),
                    # a bare OSError from getresponse(), or urllib's wrap of one, is NOT provably unsent
                    OSError(errno.EHOSTUNREACH, "no route"), OSError(errno.ENETUNREACH, "unreachable"),
                    OSError(errno.EADDRNOTAVAIL, "no addr"),
                    ir.urllib.error.URLError(OSError(errno.EHOSTUNREACH, "no route")),
                    ir.urllib.error.URLError(ConnectionResetError(104, "reset by peer")),
                    ir.urllib.error.URLError(BrokenPipeError()),
                    ConnectionRefusedError(111, "refused"), socket.gaierror(-2, "nodename")):
            with self.subTest(exc=repr(exc)):
                out, control = self.sends(exc)
                self.assertEqual((out.status, out.dispatch_unknown), ("error", True))
                self.assertTrue(control.stop.is_set())
                self.assertIn("do not re-run blindly", out.note)

    def test_only_a_connect_phase_failure_stays_a_plain_error(self):
        for exc in (ir.urllib.error.URLError(ConnectionRefusedError(111, "refused")),
                    ir.urllib.error.URLError(socket.gaierror(-2, "nodename"))):
            with self.subTest(exc=repr(exc)):
                out, control = self.sends(exc)
                self.assertEqual((out.status, out.dispatch_unknown), ("error", False))
                self.assertFalse(control.stop.is_set())
                self.assertTrue(out.note.startswith("dispatch: "))

    def test_a_non_object_200_body_is_a_plain_error_untargeted_and_unknown_when_targeted(self):
        for risk, code, unknown in (("safe", 200, False), ("destructive", 200, True),
                                    ("destructive", 202, True)):
            class Client:
                def execute_instruction(self, *a, **k):
                    return code, [1, 2]

            d = ir.Definition(id="g", plugin="p", action="a", type="action", platforms=[],
                              parameters={}, result_columns=[], approval_mode="auto", risk=risk,
                              file="g.yaml")
            control = ir.RunControl()
            out = ir.exercise(Client(), d, {"g": {}}, 5, AGENT, "linux", NullManifest(), control)
            with self.subTest(risk=risk, code=code):
                self.assertEqual((out.status, out.dispatch_unknown, control.stop.is_set()),
                                 ("error", unknown, unknown))
                self.assertIn("not a JSON object", out.note)

    def test_an_untargeted_transport_failure_is_unchanged(self):
        out, control = self.sends(socket.timeout("t"), defn_risk="safe")
        self.assertEqual((out.dispatch_unknown, control.stop.is_set()), (False, False))
        self.assertTrue(out.note.startswith("dispatch: "))

    def test_a_stalled_dispatch_is_counted_conservatively(self):
        self.fake.execute = lambda post: (200, b"{}", 1.3)
        with mock.patch.object(ir, "DEFAULT_DISPATCH_TIMEOUT_S", 1):
            r = self.run_runner(self.DEFS, overrides=self.OV)
        self.assertEqual(r.rc, 1)
        self.assertIn("0 dispatched, 1 dispatch_unknown", r.out)
        self.assertEqual([a[3] for a in self.metrics if a[2] == "instructions_targeted_dispatched"], [1])
        self.assertEqual(len(self.fake.posts), 1)
        self.settle()

    def test_all_pending_approval_means_nothing_executed(self):
        self.fake.execute = lambda post: (202, b'{"status": "pending_approval", "approval_id": "a"}', 0)
        r = self.run_runner(self.DEFS[:2], overrides=self.OV)
        self.assertEqual(r.rc, 1)
        self.assertIn("no destructive/forensic row was executed (2 pending_approval, 0 skipped)", r.err)

    def test_a_dispatched_run_is_not_nothing_executed(self):
        r = self.run_runner(self.DEFS[:1], overrides=self.OV)
        self.assertEqual(r.rc, 0, r.err)
        self.assertNotIn("was executed", r.err)

    def test_chargen_start_is_unsupported_even_with_an_override(self):
        defs = [definition("testing.chargen.start", "destructive"), definition("t.clear", "destructive")]
        r = self.run_runner(defs, overrides={"testing.chargen.start": {}, "t.clear": {}})
        self.assertEqual(self.fake.posted_ids(), ["t.clear"])
        self.assertIn("unsupported in targeted runs: streams until stopped", r.outcome("testing.chargen.start")["note"])
        self.assertIn("start and stop it by hand through the dashboard or REST with agent_ids",
                      r.outcome("testing.chargen.start")["note"])
        self.assertIn("warning: override for testing.chargen.start skipped", r.err)

    def test_only_chargen_covered_exits_2_before_login(self):
        r = self.run_runner([definition("testing.chargen.start", "destructive")],
                            overrides={"testing.chargen.start": {}})
        self.assertEqual((r.rc, self.fake.logins, self.fake.posts), (2, 0, []))


class OutputAndEscape(RunnerCase):
    def test_an_unwritable_output_path_exits_2_before_login(self):
        missing = str(self.tmp / "no_such_dir" / "out.json")
        r = self.run_runner([definition("t.clear", "destructive")], overrides={"t.clear": {}},
                            extra=["--output", missing])
        self.assertEqual((r.rc, self.fake.logins, self.fake.posts), (2, 0, []))
        self.assertIn("--output", r.err)

    def test_the_output_probe_leaves_nothing_behind_and_keeps_an_existing_file(self):
        fresh = self.tmp / "fresh.json"
        self.assertEqual(ir.check_output_writable(str(fresh)), "")
        self.assertFalse(fresh.exists())
        kept = self.tmp / "kept.json"
        kept.write_text("keep")
        self.assertEqual(ir.check_output_writable(str(kept)), "")
        self.assertEqual(kept.read_text(), "keep")

    def test_a_failed_final_write_warns_and_never_raises(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            ir.write_output(str(self.tmp / "no_such_dir" / "out.json"), {"a": 1})
        self.assertIn("warning: could not write --output", err.getvalue())

    def test_esc_covers_controls_c1_separators_bidi_and_all_non_ascii(self):
        for ch, want in (("\x1b", "\\x1b"), ("\x7f", "\\x7f"), ("\x9b", "\\u009b"),
                         ("\u2028", "\\u2028"), ("\u2029", "\\u2029"), ("\u202e", "\\u202e"),
                         ("\u2066", "\\u2066"), ("\ufeff", "\\ufeff"), ("\u0416", "\\u0416"),
                         ("\U0001f600", "\\U0001f600")):
            with self.subTest(ch=want):
                self.assertEqual(ir.esc("a" + ch + "b"), "a" + want + "b")
        self.assertEqual(ir.esc("plain text 123"), "plain text 123")
        self.assertTrue(ir.esc("".join(chr(i) for i in range(0x20, 0x300))).isascii())

    def test_a_cyrillic_hostname_with_a_c1_control_prints_without_raising(self):
        evil = "\u0425\u043e\u0441\u0442\x9b-1"
        self.fake.agents = [dict(self.fake.agents[0], hostname=evil)]
        r = self.run_runner([definition("t.clear", "destructive")], overrides={"t.clear": {}},
                            targeted=False, extra=["--target-agent-id", AGENT, "--confirm-target", evil,
                                                   "--run-id", RUN_ID])
        self.assertEqual(r.rc, 0, r.err)
        self.assertTrue((r.out + r.err).isascii())
        self.assertIn("\\u0425\\u043e\\u0441\\u0442\\u009b-1", r.out)

    def test_a_control_character_in_an_agent_id_is_escaped_in_the_note(self):
        self.fake.polls = lambda cid, n: [row(status=FAILURE, agent_id="a\x1b[2Jb\x7f")]
        r = self.run_runner([definition("t.clear", "destructive")], overrides={"t.clear": {}})
        blob = json.dumps(r.summary) + r.out + r.err
        self.assertNotIn("\x1b", blob)
        self.assertNotIn("\x7f", blob)

    def test_a_run_id_with_a_trailing_newline_is_refused(self):
        for bad in ("ok\n", "ok\r", ""):
            if not bad:
                continue
            with self.subTest(repr(bad)):
                r = self.run_runner([definition("t.safe", "safe")], risks=("safe",), targeted=False,
                                    extra=[f"--run-id={bad}"])
                self.assertEqual((r.rc, self.fake.logins), (2, 0))
        r = self.run_runner([definition("t.safe", "safe")], risks=("safe",), targeted=False,
                            extra=["--run-id=" + "a" * 64])
        self.assertEqual(r.rc, 0, r.err)
        r = self.run_runner([definition("t.safe", "safe")], risks=("safe",), targeted=False,
                            extra=["--run-id=a.b_c-d"])
        self.assertEqual(r.rc, 0, r.err)


class Supplemental(RunnerCase):
    DEFS = [definition(f"t.d{i}", "destructive") for i in range(6)]
    OV = {f"t.d{i}": {} for i in range(6)}

    def test_403_on_execute_counts_as_an_auth_failure(self):
        self.fake.execute = lambda post: (403, b'{"error": {"code": 403, "message": "no"}}', 0)
        r = self.run_runner(self.DEFS, overrides=self.OV)
        self.assertEqual((r.rc, len(self.fake.posts)), (1, 3))

    def test_the_auth_counter_resets_on_a_non_auth_answer(self):
        codes = iter([401, 200, 401, 401, 200, 200])

        def execute(post):
            c = next(codes)
            body = b'{"error": {"code": 401, "message": "no"}}' if c == 401 else \
                json.dumps({"command_id": "c", "agents_reached": 1}).encode()
            return c, body, 0

        self.fake.execute = execute
        r = self.run_runner(self.DEFS, overrides=self.OV)
        self.assertEqual(len(self.fake.posts), 6)
        self.assertNotIn("consecutive", r.err)

    def test_a_400_is_not_dispatched(self):
        self.fake.execute = lambda post: (400, b'{"error":{"code":400,"message":"m"}}', 0)
        r = self.run_runner(self.DEFS[:1], overrides=self.OV)
        self.assertFalse(r.outcome("t.d0")["dispatched"])
        self.assertIn("0 dispatched", r.out)

    def test_the_failed_tally_counts_errors_and_failures(self):
        self.fake.polls = lambda cid, n: [row(status=FAILURE)]
        r = self.run_runner(self.DEFS[:2], overrides=self.OV)
        self.assertIn("2 failed", r.out)

    def test_an_exception_in_the_pool_loop_exits_1(self):
        with mock.patch.object(ir.concurrent.futures, "wait", side_effect=RuntimeError("bug")):
            r = self.run_runner(self.DEFS[:1], overrides=self.OV)
        self.assertEqual(r.rc, 1)

    def test_an_agent_reporting_no_os_is_refused(self):
        self.fake.agents = [dict(self.fake.agents[0], os="")]
        r = self.run_runner(self.DEFS[:1], overrides=self.OV)
        self.assertEqual((r.rc, self.fake.posts), (2, []))

    def test_no_override_warning_for_a_definition_without_an_entry(self):
        r = self.run_runner(self.DEFS[:2], overrides={"t.d0": {}})
        self.assertNotIn("warning: override for t.d1", r.err)


class BroadcastGrading(unittest.TestCase):
    """Drive the real exercise path with production-shaped rows and a deterministic clock."""

    def setUp(self):
        self.now = 0.0
        self.calls = []
        self.sent = []
        self.addCleanup(ir._INTERRUPT.clear)
        ir._INTERRUPT.clear()
        for name, value in (("monotonic", lambda: self.now), ("sleep", self.advance)):
            patch = mock.patch.object(ir.time, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def advance(self, seconds):
        self.now += seconds

    def grade(self, *polls, risk="safe", reached=1, timeout=2, payload=None, def_id="g",
              parameters=None, overrides=None):
        owner = self

        class Client:
            n = -1

            def execute_instruction(self, sent_id, params):
                owner.sent.append((sent_id, dict(params)))
                return 200, payload if payload is not None else {"command_id": "c", "agents_reached": reached}

            def get_responses(self, command_id, *, offset=0):
                owner.calls.append((command_id, offset))
                if offset == 0:
                    self.n += 1
                answer = polls[min(self.n, len(polls) - 1)]
                if callable(answer):
                    return answer(offset)
                return {"responses": answer} if isinstance(answer, list) else answer

        d = ir.Definition(id=def_id, plugin="p", action="a", type="action", platforms=[],
                          parameters=parameters or {}, result_columns=[], approval_mode="auto",
                          risk=risk, file="g.yaml")
        return ir.exercise(Client(), d, overrides or {}, timeout)

    def test_success_including_empty_or_error_looking_output_passes(self):
        for risk in ("safe", "mutating"):
            for output in ("", "error|0|legitimate data"):
                with self.subTest(risk=risk, output=output):
                    self.assertEqual(self.grade([row(output=output)], risk=risk).status, "pass")

    def test_each_terminal_failure_fails_even_without_output_or_beside_success(self):
        for risk in ("safe", "mutating"):
            for status in (FAILURE, TIMEOUT, REJECTED):
                for output in ("", "some output"):
                    with self.subTest(risk=risk, status=status, output=output):
                        result = self.grade([row(), row(status=status, output=output)], risk=risk)
                        self.assertEqual(result.status, "fail")
                        self.assertIn(ir.STATUS_NAMES[status], result.note)

    def test_a_plugin_failure_on_a_synthesis_fixed_row_still_fails_the_gate(self):
        # echo.query used to fail because the runner sent from="x". The fix changes what is SENT, not
        # how the answer is graded: the same row with the bad value forced back in must still fail.
        schema = {"type": "object", "properties": {"from": {"type": "string"}}}
        good = self.grade([row()], def_id="crossplatform.echo.query", parameters=schema)
        self.assertEqual(good.status, "pass")
        self.assertEqual(self.sent[-1], ("crossplatform.echo.query", {"from": "0"}))
        bad = self.grade([row(status=FAILURE, output="error|invalid 'from' parameter (must be epoch seconds)")],
                         def_id="crossplatform.echo.query", parameters=schema, overrides={"crossplatform.echo.query": {"from": "x"}})
        self.assertEqual(self.sent[-1], ("crossplatform.echo.query", {"from": "x"}))
        self.assertEqual(bad.status, "fail")

    def test_list_dir_and_read_are_sent_the_seeded_paths_through_exercise(self):
        schema = {"type": "object", "required": ["path"], "properties": {"path": {"type": "string"}}}
        with tempfile.TemporaryDirectory(prefix="yuzu_test_seedcase_") as base, \
                ir.seeded_directory(base) as seed:
            self.grade([row()], def_id="crossplatform.files.list_dir", parameters=schema)
            self.grade([row()], def_id="crossplatform.files.read", parameters=schema)
            self.grade([row()], def_id="crossplatform.files.exists", parameters=schema)
        self.assertEqual(self.sent[0], ("crossplatform.files.list_dir", {"path": seed}))
        self.assertEqual(self.sent[1], ("crossplatform.files.read", {"path": os.path.join(seed, "a.txt")}))
        self.assertEqual(self.sent[2][1]["path"], ir._HOST_PATHS[ir.HOST]["file"])  # per definition

    def test_named_skips_dispatch_nothing_and_say_why(self):
        for def_id in ("agent.http_client.get", "agent.http_client.head"):
            with self.subTest(def_id=def_id):
                result = self.grade([row()], def_id=def_id)
                self.assertEqual(result.status, "skip")
                self.assertIn("SSRF", result.note)
        self.assertEqual(self.sent, [])

    def test_echo_configure_is_skipped_by_name_and_never_written(self):
        schema = {"type": "object", "properties": {"db_budget_bytes": {"type": "string"}}}
        result = self.grade([row()], risk="mutating", def_id="crossplatform.echo.configure",
                            parameters=schema)
        self.assertEqual(result.status, "skip")
        self.assertIn("Echo byte budget", result.note)
        self.assertEqual(self.sent, [])

    def test_privileged_rows_skip_only_when_the_rig_says_so(self):
        for def_id in ("device.network_actions.ping", "device.network_actions.flush_dns"):
            with self.subTest(def_id=def_id):
                with mock.patch.dict(os.environ, {ir.SKIP_PRIVILEGED_ENV: "1"}):
                    skipped = self.grade([row()], risk="mutating", def_id=def_id)
                self.assertEqual(skipped.status, "skip")
                self.assertIn(ir.SKIP_PRIVILEGED_ENV, skipped.note)
                self.assertEqual(self.sent, [])
                env = {k: v for k, v in os.environ.items() if k != ir.SKIP_PRIVILEGED_ENV}
                with mock.patch.dict(os.environ, env, clear=True):
                    ran = self.grade([row(status=FAILURE)], risk="mutating", def_id=def_id)
                self.assertEqual(ran.status, "fail")   # a normal host still runs it and still fails it
                self.assertEqual(len(self.sent), 1)
                self.sent.clear()

    def test_running_output_waits_for_terminal_and_historical_chunks_are_allowed(self):
        running = row(status=RUNNING, output="partial")
        terminal = {**row(), "id": 2}
        result = self.grade([running], [terminal, running])  # API's descending-time order
        self.assertEqual(result.status, "pass")
        self.assertEqual(len(self.calls), 2)
        self.assertGreater(self.now, 0)

    def test_in_place_finalization_of_empty_terminal_frame_passes(self):
        self.assertEqual(self.grade([row(status=RUNNING)], [row()]).status, "pass")
        self.assertEqual(len(self.calls), 2)

    def test_every_reached_agent_must_finish_including_quiet_agents(self):
        for pending in ([], [row(status=RUNNING, agent_id="other")]):
            with self.subTest(pending=pending):
                result = self.grade([row(), *pending], reached=2)
                self.assertEqual(result.status, "fail")
                self.assertIn("1/2 agents", result.note)

    def test_multiple_chunks_never_count_as_multiple_completed_agents(self):
        self.assertEqual(self.grade([row(), {**row(), "id": 2}], reached=2).status, "fail")

    def test_second_agent_terminal_arriving_later_completes_broadcast(self):
        result = self.grade([row()], [row(), row(agent_id="other")], reached=2)
        self.assertEqual(result.status, "pass")
        self.assertEqual(len(self.calls), 2)

    def test_running_forever_and_no_rows_reach_deadline_without_passing(self):
        for rows in ([], [row(status=RUNNING)]):
            with self.subTest(rows=rows):
                start = self.now
                result = self.grade(rows)
                self.assertEqual(result.status, "fail")
                self.assertGreaterEqual(self.now - start, 2)

    def test_terminal_result_on_final_poll_is_not_lost(self):
        result = self.grade(*([[]] * 4), [row()])
        self.assertEqual(result.status, "pass")
        self.assertEqual(self.now, 2)

    def test_malformed_status_or_identity_is_never_success(self):
        bad = [None, True, False, "ok", "error", "running", 1.0, -1, 5]
        rows = [{**row(), "status": status} for status in bad]
        rows += [{**row(), "agent_id": agent} for agent in (None, "", " ", 7, [])]
        rows += [{**row(), "instruction_id": "another-command"}, "not-an-object"]
        for response in rows:
            with self.subTest(response=response):
                self.assertEqual(self.grade([response]).status, "fail")

    def test_error_detail_or_legacy_nonzero_rc_can_only_add_failure(self):
        for response in ({**row(), "error_detail": "boom"}, {**row(), "error_detail": None},
                         {**row(), "rc": 2}, {**row(), "return_code": 3}):
            with self.subTest(response=response):
                self.assertEqual(self.grade([response]).status, "fail")

    def test_missing_or_invalid_reached_count_fails_before_polling(self):
        for reached in (None, True, 0, -1, "1", 1.0):
            with self.subTest(reached=reached):
                self.calls.clear()
                self.assertEqual(self.grade([row()], reached=reached).status, "fail")
                self.assertEqual(self.calls, [])

    def test_more_agents_than_dispatched_is_invalid_evidence(self):
        self.assertEqual(self.grade([row(), row(agent_id="other")]).status, "fail")

    def test_malformed_or_failed_poll_body_never_becomes_empty_success(self):
        for answer in ({}, "html", {"responses": None}, {"responses": {}},
                       {"error": "HTTP 503"}, {"responses": [row()], "result_truncated_by_cap": True}):
            with self.subTest(answer=answer):
                self.assertEqual(self.grade(answer).status, "fail")

    def test_full_pages_are_followed_before_success_or_failure_verdict(self):
        first = [{**row(), "id": i + 1} for i in range(100)]
        for terminal in (SUCCESS, FAILURE):
            with self.subTest(terminal=terminal):
                self.calls.clear()
                result = self.grade(lambda offset: {"responses": first if offset == 0 else
                                                   [row(status=terminal, agent_id="other")]}, reached=2)
                self.assertEqual(result.status, "pass" if terminal == SUCCESS else "fail")
                self.assertEqual(self.calls, [("c", 0), ("c", 100)])

    def test_full_success_page_still_needs_a_complete_read(self):
        first = [row() for _ in range(100)]
        result = self.grade(lambda offset: {"responses": first} if offset == 0 else
                            {"error": "HTTP 503"})
        self.assertEqual(result.status, "fail")
        self.assertIn("poll failed", result.note)

    def test_pagination_is_bounded_even_when_every_page_is_full(self):
        def full_page(offset):
            self.advance(1)
            return {"responses": [row() for _ in range(100)]}
        result = self.grade(full_page)
        self.assertEqual(result.status, "fail")
        self.assertIn("pagination", result.note)
        self.assertEqual(len(self.calls), 2)


class BroadcastPagination(RunnerCase):
    def test_real_client_reads_later_page_before_grading_broadcast(self):
        self.fake.execute = lambda post: (200, json.dumps(
            {"command_id": "c", "agents_reached": 2}).encode(), 0.0)
        self.fake.response_pages = {
            0: [{**row(), "id": i + 1} for i in range(100)],
            100: [row(status=FAILURE, agent_id="other")],
        }
        result = self.run_runner([definition("t.safe", "safe")], risks=("safe",), targeted=False)
        self.assertEqual(result.rc, 1)
        self.assertEqual(result.outcome("t.safe")["status"], "fail")
        self.assertIn("FAILURE", result.outcome("t.safe")["note"])
        self.assertIn("/api/responses/c?offset=100", [path for method, path, ua in self.fake.requests])


class VerdictlessRowsStopTheRun(RunnerCase):
    """A targeted row that ends without a verdict from terminal rows stops the run (round 3)."""

    DEFS = [definition(f"t.d{i}", "destructive") for i in range(3)]
    OV = {f"t.d{i}": {} for i in range(3)}

    def assert_stopped(self, r, reason_fragment):
        self.assertEqual(r.rc, 1)
        self.assertEqual(self.fake.posted_ids(), ["t.d0"])
        self.assertEqual(r.outcome("t.d0")["status"], "fail")
        for i in (1, 2):
            out = r.outcome(f"t.d{i}")
            self.assertEqual(out["status"], "skip")
            self.assertIn(reason_fragment, out["note"])

    def test_a_quiet_long_running_action_stops_the_run_at_the_deadline(self):
        # The server stores no row for a quiet action until its terminal frame arrives.
        self.fake.polls = lambda cid, n: [] if n < 400 else [row()]
        r = self.run_runner(self.DEFS, overrides=self.OV, extra=["--poll-timeout", "1"])
        self.assert_stopped(r, "stopped: previous row returned no response rows")
        self.assertIn("a quiet long-running action shows no rows", r.outcome("t.d0")["note"])

    def test_a_quiet_action_that_finishes_in_time_passes(self):
        self.fake.polls = lambda cid, n: [] if n < 5 else [row()]
        r = self.run_runner(self.DEFS, overrides=self.OV)
        self.assertEqual(r.rc, 0, r.err)
        self.assertEqual(len(self.fake.posts), 3)

    def test_polls_failing_for_any_reason_stop_the_run(self):
        cases = {
            "404": lambda cid, n: (404, b'{"error": {"code": 404, "message": "gone"}}'),
            "500": lambda cid, n: (500, b'{"error": {"code": 500, "message": "boom"}}'),
            "html": lambda cid, n: (200, b"<html>proxy</html>"),
        }
        for label, script in cases.items():
            with self.subTest(label):
                self.fake.posts.clear()
                self.fake.poll_script = script
                r = self.run_runner(self.DEFS, overrides=self.OV, extra=["--poll-timeout", "1"])
                self.assert_stopped(r, "stopped: previous row's responses could not be read")
                self.assertIn("poll failed", r.outcome("t.d0")["note"])

    def test_running_rows_then_failing_polls_stop_at_the_deadline(self):
        def script(cid, n):
            if n == 1:
                return 200, json.dumps({"responses": [row(status=RUNNING, output="part")]}).encode()
            return 500, b'{"error": {"code": 500, "message": "boom"}}'

        self.fake.poll_script = script
        r = self.run_runner(self.DEFS, overrides=self.OV, extra=["--poll-timeout", "1"])
        self.assertEqual((r.rc, self.fake.posted_ids()), (1, ["t.d0"]))
        note = r.outcome("t.d0")["note"]
        self.assertIn("still running", note)
        self.assertIn("poll failed", note)
        # with several reasons at once the most informative one is the stop reason
        self.assertEqual(r.outcome("t.d1")["note"], "stopped: previous row still running")

    def test_a_terminal_failure_row_is_a_known_outcome_and_does_not_stop(self):
        self.fake.polls = lambda cid, n: [row(status=FAILURE, error_detail="no")]
        r = self.run_runner(self.DEFS, overrides=self.OV)
        self.assertEqual(r.rc, 1)
        self.assertEqual(len(self.fake.posts), 3)
        self.assertEqual([r.outcome(f"t.d{i}")["status"] for i in range(3)], ["fail"] * 3)

    def test_responses_null_after_an_accepted_post_is_dispatch_unknown_and_stops(self):
        for label, raw in (("null", b'{"responses": null}'), ("string", b'{"responses": "x"}')):
            with self.subTest(label):
                self.fake.posts.clear()
                self.fake.responses_raw = raw
                r = self.run_runner(self.DEFS, overrides=self.OV)
                first = r.outcome("t.d0")
                self.assertEqual((first["status"], first["dispatch_unknown"]), ("error", True))
                self.assertEqual(self.fake.posted_ids(), ["t.d0"])
                self.assertEqual(r.rc, 1)
                self.assertEqual(r.outcome("t.d1")["status"], "skip")

    def test_an_unusable_command_id_is_dispatch_unknown_and_stops(self):
        for label, body in (("int", b'{"command_id": 5}'), ("missing", b"{}"), ("empty", b'{"command_id": ""}')):
            with self.subTest(label):
                self.fake.posts.clear()
                self.fake.execute = lambda post, body=body: (200, body, 0)
                r = self.run_runner(self.DEFS, overrides=self.OV)
                self.assertTrue(r.outcome("t.d0")["dispatch_unknown"])
                self.assertEqual(self.fake.posted_ids(), ["t.d0"])
                self.assertEqual(r.rc, 1)

    def test_a_dispatch_unknown_row_counts_in_the_tally_once(self):
        self.fake.responses_raw = b'{"responses": null}'
        r = self.run_runner(self.DEFS[:1], overrides=self.OV)
        self.assertIn("0 dispatched, 1 dispatch_unknown", r.out)
        self.assertEqual(r.summary["dispatch_unknown"], 1)
        self.assertIn(self.fake.manifest_path, r.outcome("t.d0")["note"])
        self.assertEqual([a[3] for a in self.metrics if a[2] == "instructions_targeted_dispatched"], [1])

    def test_post_answers_that_may_have_started_the_action_are_dispatch_unknown(self):
        for label, code, body in (
                ("500", 500, b'{"error": {"code": 500, "message": "dispatch failed"}}'),
                ("502", 502, b"<html>bad gateway</html>"), ("504", 504, b"<html>timeout</html>"),
                ("503 store busy", 503, b'{"error": {"code": 503, "message": "store busy"}}'),
                # the generic route body also covers a failed send on the agent stream
                ("503 no agents reached", 503,
                 b'{"error": {"code": 503, "message": "no agents reached: every '
                 b'target was unreachable or excluded by an in-flight per-device '
                 b'concurrency claim."}}')):
            with self.subTest(label):
                self.fake.posts.clear()
                self.fake.execute = lambda post, code=code, body=body: (code, body, 0)
                r = self.run_runner(self.DEFS, overrides=self.OV)
                self.assertTrue(r.outcome("t.d0")["dispatch_unknown"])
                self.assertEqual((r.rc, len(self.fake.posts)), (1, 1))

    def test_pre_dispatch_refusals_stay_plain_failures(self):
        six = ("containment_unreadable", "route_unreadable", "os_gate_unreadable", "quarantined",
               "plugin_not_found", "kill_switched_os")
        refusals = [(503, {"error": {"code": 503, "message": "m", "reason": reason}}) for reason in six]
        refusals += [(400, {"error": {"code": 400, "message": "bad"}}),
                     (403, {"error": {"code": 403, "message": "no"}}),
                     (404, {"error": {"code": 404, "message": "nope"}}),
                     (429, {"error": {"code": 429, "message": "slow down"}}),
                     (409, {"error": {"code": 409, "message": "conflict"}}),
                     (422, {"error": {"code": 422, "message": "unprocessable"}}),
                     (499, {"error": {"code": 499, "message": "client closed"}})]
        for code, body in refusals:
            with self.subTest(code=code, body=body["error"].get("reason", body["error"]["message"])):
                self.fake.posts.clear()
                self.fake.execute = lambda post, code=code, body=body: (code, json.dumps(body).encode(), 0)
                r = self.run_runner(self.DEFS[:1], overrides=self.OV)
                out = r.outcome("t.d0")
                self.assertEqual((out["status"], out["dispatch_unknown"]), ("fail", False))
                reason = body["error"].get("reason")
                if reason:
                    self.assertIn(f"HTTP {code} {reason}:", out["note"])

    def test_every_other_answer_is_dispatch_unknown_and_stops(self):
        cases = {"524": (524, b"<html>timeout</html>"), "501": (501, b"{}"), "507": (507, b"{}"),
                 "505": (505, b"{}"), "302": (302, b""), "203": (203, b"{}"),
                 "202 no status": (202, b"{}"), "202 other status": (202, b'{"status": "queued"}'),
                 "503 no reason": (503, b'{"error": {"code": 503, "message": "store busy"}}'),
                 "503 reason at top level only": (503, b'{"reason": "quarantined", "error": '
                                                       b'{"code": 503, "message": "m"}}')}
        for label, (code, body) in cases.items():
            with self.subTest(label):
                self.fake.posts.clear()
                self.fake.execute = lambda post, code=code, body=body: (code, body, 0)
                r = self.run_runner(self.DEFS, overrides=self.OV)
                self.assertTrue(r.outcome("t.d0")["dispatch_unknown"], label)
                self.assertEqual((r.rc, self.fake.posted_ids()), (1, ["t.d0"]))
                self.assertEqual(r.outcome("t.d1")["note"], "stopped: previous dispatch outcome unknown")

    def test_a_connection_reset_or_close_after_the_request_was_read_is_dispatch_unknown(self):
        for mode in ("rst", "close"):
            with self.subTest(mode):
                self.fake.posts.clear()
                self.fake.execute_mode = mode
                r = self.run_runner(self.DEFS, overrides=self.OV)
                self.assertTrue(r.outcome("t.d0")["dispatch_unknown"])
                self.assertEqual((r.rc, self.fake.posted_ids()), (1, ["t.d0"]))

    def test_poll_timeout_below_one_is_refused_for_a_targeted_run_only(self):
        r = self.run_runner(self.DEFS[:1], overrides=self.OV, poll_timeout="0")
        self.assertEqual((r.rc, self.fake.logins, self.fake.posts), (2, 0, []))
        self.assertIn("--poll-timeout of at least 1", r.err)

    def test_the_stop_message_names_the_manifest_and_how_to_resume(self):
        self.fake.polls = lambda cid, n: []
        r = self.run_runner(self.DEFS, overrides=self.OV, extra=["--poll-timeout", "1"])
        self.assertIn(f"manifest: {self.fake.manifest_path}", r.err)
        self.assertIn("records attempts, not outcomes", r.err)
        self.assertIn("--only-id (one id) or an anchored --match regex", r.err)
        self.assertIn("raise --poll-timeout if it needs longer", r.err)
        self.assertIn("not started: t.d1, t.d2", r.err)
        self.assertEqual(r.summary["stop_reason"][:20], "a targeted row ended")


class PollRefusalIntegration(RunnerCase):
    """Refused polls through the real poll loop, with the real A4 body shape."""

    DEFS = [definition(f"t.d{i}", "destructive") for i in range(3)]
    OV = {f"t.d{i}": {} for i in range(3)}

    @staticmethod
    def a4(code, message, permission=None):
        err = {"code": code, "message": message, "correlation_id": "cid-1", "retry_after_ms": 5000}
        if permission:
            err["permission"] = permission
        return json.dumps({"error": err, "meta": {"api_version": "v1"}}).encode()

    @staticmethod
    def rows(*r):
        return 200, json.dumps({"responses": list(r)}).encode()

    def test_the_a4_message_and_permission_reach_the_note(self):
        self.fake.poll_script = lambda cid, n: (403, self.a4(403, "permission denied: Response:Read",
                                                             "Response:Read"))
        r = self.run_runner(self.DEFS, overrides=self.OV)
        note = r.outcome("t.d0")["note"]
        self.assertIn("poll failed: HTTP 403 permission denied: Response:Read (needs Response:Read); "
                      "could not read", note)

    def test_codes_that_count_as_refusals_each_stop_after_three(self):
        for code in (401, 403, 503):
            with self.subTest(code=code):
                self.fake.posts.clear()
                self.fake.poll_script = lambda cid, n, code=code: (code, self.a4(code, "refused"))
                r = self.run_runner(self.DEFS, overrides=self.OV)
                self.assertEqual((r.rc, len(self.fake.posts)), (1, 1))
                self.assertIn("targeted polls refused", r.summary["stop_reason"])

    def test_the_refusal_counter_resets_on_an_answered_poll(self):
        def script(cid, n):
            if n in (1, 2, 4, 5):
                return 403, self.a4(403, "no")
            if n == 3:
                return self.rows(row(status=RUNNING, output="part"))
            return self.rows(row())

        self.fake.poll_script = script
        r = self.run_runner(self.DEFS[:1], overrides=self.OV)
        self.assertEqual(r.rc, 0, r.err)
        self.assertEqual(r.summary["stop_reason"], "")

    def test_a_garbage_answer_is_neutral_so_refusals_around_it_still_add_up(self):
        def script(cid, n):
            if n == 3:
                return 200, b"<html>garbage</html>"
            if n in (1, 2, 4):
                return 403, self.a4(403, "no")
            return self.rows(row())   # only reached if the garbage answer reset the count

        self.fake.poll_script = script
        r = self.run_runner(self.DEFS, overrides=self.OV)
        self.assertEqual((r.rc, len(self.fake.posts)), (1, 1))
        self.assertIn("targeted polls refused", r.summary["stop_reason"])


class RunLevelAccounting(RunnerCase):
    DEFS = [definition("t.safe", "safe"), definition("t.d0", "destructive"),
            definition("t.d1", "destructive")]
    OV = {"t.d0": {}, "t.d1": {}}

    def pending(self, post):
        if post["id"].startswith("t.d"):
            return 202, b'{"status": "pending_approval", "approval_id": "a"}', 0
        return 200, json.dumps({"command_id": "c", "agents_reached": 1}).encode(), 0

    def test_a_safe_row_that_ran_does_not_hide_that_no_destructive_row_did(self):
        self.fake.execute = self.pending
        r = self.run_runner(self.DEFS, risks=("safe", "destructive"), overrides=self.OV)
        self.assertEqual(r.rc, 1)
        self.assertIn("no destructive/forensic row was executed (2 pending_approval, 0 skipped)", r.err)

    def test_an_untargeted_run_whose_rows_are_all_pending_still_exits_0(self):
        self.fake.execute = lambda post: (202, b'{"status": "pending_approval", "approval_id": "a"}', 0)
        r = self.run_runner([definition("t.safe", "safe")], risks=("safe",), targeted=False)
        self.assertEqual(r.rc, 0, r.err)
        self.assertNotIn("was executed", r.err)

    def test_dispatch_unknown_rows_count_as_executed_for_the_nothing_executed_check(self):
        self.fake.responses_raw = b'{"responses": null}'
        r = self.run_runner(self.DEFS[1:2], overrides=self.OV)
        self.assertNotIn("was executed", r.err)

    def test_an_unwritable_final_output_only_warns(self):
        bad = str(self.tmp / "no_such_dir" / "out.json")
        with mock.patch.object(ir, "check_output_writable", return_value=""):
            r = self.run_runner(self.DEFS[1:2], overrides=self.OV, extra=["--output", bad])
        self.assertEqual(r.rc, 0, r.err)
        self.assertIn("warning: could not write --output", r.err)

    @unittest.skipUnless(hasattr(os, "symlink") and sys.platform != "win32", "needs symlinks")
    def test_output_through_a_symlink_is_refused(self):
        target = self.tmp / "real.json"
        target.write_text("keep")
        link = self.tmp / "link.json"
        os.symlink(target, link)
        for path in (link, self.tmp / "dangling_link.json"):
            if path.name.startswith("dangling"):
                os.symlink(self.tmp / "nowhere.json", path)
            with self.subTest(path=path.name):
                r = self.run_runner(self.DEFS[1:2], overrides=self.OV, extra=["--output", str(path)])
                self.assertEqual((r.rc, self.fake.logins, self.fake.posts), (2, 0, []))
                self.assertIn("refusing to write through a symlink", r.err)
        self.assertEqual(target.read_text(), "keep")

    def test_the_summary_records_stop_reason_and_unknown_count(self):
        self.fake.polls = lambda cid, n: []
        r = self.run_runner(self.DEFS[1:], overrides=self.OV, extra=["--poll-timeout", "1"])
        self.assertEqual(r.summary["aborted"], "")
        self.assertIn("no response rows", r.summary["stop_reason"] + r.outcome("t.d0")["note"])
        self.assertEqual(r.summary["dispatch_unknown"], 0)
        self.assertEqual(len(r.summary["outcomes"]), 2)


class ConsoleSafety(RunnerCase):
    def test_outcome_short_is_ascii_and_escapes_the_id(self):
        line = ir.Outcome("a\x1bbЖ", "safe", "pass", 1, note="n").short()
        self.assertTrue(line.isascii())
        self.assertIn(" - ", line)
        self.assertNotIn("\x1b", line)

    def test_help_is_ascii(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            ir.parse_args(["--help"])
        self.assertTrue(out.getvalue().isascii())

    @unittest.skipIf(sys.platform == "win32", "control characters in a file name")
    def test_the_manifest_path_is_escaped_in_the_banner(self):
        odd = self.tmp / "m\x1bdir"
        odd.mkdir()
        self.fake.manifest_path = str(odd / "m.jsonl")
        r = self.run_runner([definition("t.clear", "destructive")], overrides={"t.clear": {}})
        self.assertEqual(r.rc, 0, r.err)
        self.assertNotIn("\x1b", r.out + r.err)
        self.assertIn("m\\x1bdir", r.out)

    def test_main_makes_stdout_line_buffered(self):
        raw = io.TextIOWrapper(io.BytesIO(), encoding="utf-8", write_through=False)
        self.assertFalse(raw.line_buffering)
        with contextlib.redirect_stdout(raw), contextlib.redirect_stderr(io.StringIO()):
            ir.main(["--dashboard", "http://127.0.0.1:9", "--password", "p", "--risks", "destructive"])
        self.assertTrue(raw.line_buffering)


@unittest.skipIf(sys.platform == "win32" or not shutil.which("bash"), "needs bash and a POSIX shell shim")
class BashEntry(unittest.TestCase):
    """scripts/test/instructions-tests.sh against a python3 shim that records its argv."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="yuzu_test_bash_")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        shim = self.tmp / "python3"
        shim.write_text('#!/bin/sh\n[ "$1" = "-c" ] && exit 0\nprintf \'%s\\0\' "$@" > "$REC"\nexit 0\n')
        shim.chmod(0o755)
        self.rec = self.tmp / "argv.rec"

    def run_bash(self, *args):
        env = dict(os.environ, PATH=f"{self.tmp}{os.pathsep}{os.environ['PATH']}", REC=str(self.rec))
        r = subprocess.run(["bash", str(ROOT / "scripts" / "test" / "instructions-tests.sh"),
                            "--dashboard", "http://127.0.0.1:1", "--password", "p", *args],
                           env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return self.rec.read_bytes().decode().split("\0")[:-1]

    def test_poll_timeout_is_passed_only_when_given(self):
        self.assertNotIn("--poll-timeout", self.run_bash())
        argv = self.run_bash("--poll-timeout", "45")
        self.assertEqual(argv[argv.index("--poll-timeout") + 1], "45")

    def test_a_comma_risks_list_becomes_space_separated_values(self):
        argv = self.run_bash("--risks", "destructive,forensic")
        i = argv.index("--risks")
        self.assertEqual(argv[i + 1:i + 3], ["destructive", "forensic"])
        self.assertTrue(argv[i + 3].startswith("--"))

    def test_network_disrupt_runs_the_containment_ceremony_against_the_one_target(self):
        argv = self.run_bash("--risks", "network-disrupt", "--target-agent-id", "id 1")
        self.assertTrue(argv[0].endswith("instructions_firewall_containment.py"), argv)
        self.assertIn("--apply-containment", argv)
        self.assertEqual(argv[argv.index("--agent-id") + 1], "id 1")
        self.assertNotIn("p", argv)  # the password goes by environment, not argv

    def test_network_disrupt_without_a_target_or_beside_another_class_is_refused(self):
        env = dict(os.environ, PATH=f"{self.tmp}{os.pathsep}{os.environ['PATH']}", REC=str(self.rec))
        for extra in (["--risks", "network-disrupt"],
                      ["--risks", "safe,network-disrupt", "--target-agent-id", "a"]):
            with self.subTest(extra=extra):
                r = subprocess.run(["bash", str(ROOT / "scripts" / "test" / "instructions-tests.sh"),
                                    "--dashboard", "http://127.0.0.1:1", "--password", "p", *extra],
                                   env=env, capture_output=True, text=True, timeout=60)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertFalse(self.rec.exists())  # nothing was started

    def test_a_target_hostname_selects_the_remote_ceremony(self):
        base = ("--risks", "network-disrupt", "--target-agent-id", "id 1")
        argv = self.run_bash(*base, "--target-agent-hostname", "host b", "--console-access-to-agent")
        self.assertIn("--remote", argv)
        self.assertEqual(argv[argv.index("--agent-hostname") + 1], "host b")
        self.assertIn("--i-have-console-access-to-the-agent", argv)
        argv = self.run_bash(*base, "--target-agent-hostname", "host b")
        self.assertIn("--remote", argv)
        self.assertEqual(argv[argv.index("--agent-hostname") + 1], "host b")
        self.assertNotIn("--i-have-console-access-to-the-agent", argv)
        argv = self.run_bash(*base)
        self.assertNotIn("--remote", argv)
        self.assertNotIn("--agent-hostname", argv)

    def test_the_console_flag_without_a_target_hostname_is_refused(self):
        env = dict(os.environ, PATH=f"{self.tmp}{os.pathsep}{os.environ['PATH']}", REC=str(self.rec))
        r = subprocess.run(["bash", str(ROOT / "scripts" / "test" / "instructions-tests.sh"),
                            "--dashboard", "http://127.0.0.1:1", "--password", "p",
                            "--risks", "network-disrupt", "--target-agent-id", "a",
                            "--console-access-to-agent"],
                           env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("--target-agent-hostname", r.stderr)
        self.assertFalse(self.rec.exists())  # nothing was started

    def test_values_with_spaces_arrive_as_single_arguments(self):
        argv = self.run_bash("--confirm-target", "Host name 1", "--manifest", "/tmp/a b/m.jsonl",
                             "--params-override", "/tmp/o v/x.json", "--target-agent-id", "id 1")
        for flag, value in (("--confirm-target", "Host name 1"), ("--manifest", "/tmp/a b/m.jsonl"),
                            ("--params-override", "/tmp/o v/x.json"), ("--target-agent-id", "id 1")):
            self.assertEqual(argv[argv.index(flag) + 1], value)


class ShippedDefaults(unittest.TestCase):
    def test_the_targeted_default_poll_timeout_is_exactly_120_seconds(self):
        # RunnerCase patches the constant to keep the suite fast, so read the shipped value.
        import ast
        tree = ast.parse((ROOT / "scripts" / "test" / "instructions_runner.py").read_text(encoding="utf-8"))
        values = [n.value.value for n in tree.body if isinstance(n, ast.Assign)
                  and any(getattr(t, "id", "") == "TARGETED_POLL_TIMEOUT_S" for t in n.targets)]
        self.assertEqual(values, [120])
        self.assertEqual(ir.DEFAULT_POLL_TIMEOUT_S, 30)


class FailClosedPost(RunnerCase):
    DEFS = [definition(f"t.d{i}", "destructive") for i in range(3)]
    OV = {f"t.d{i}": {} for i in range(3)}

    def assert_unknown_and_stopped(self, r):
        out = r.outcome("t.d0")
        self.assertEqual((out["status"], out["dispatch_unknown"]), ("error", True))
        self.assertEqual((r.rc, self.fake.posted_ids()), (1, ["t.d0"]))
        self.assertEqual(r.outcome("t.d1")["status"], "skip")

    def test_a_body_that_overflows_the_json_decoder_is_dispatch_unknown(self):
        self.fake.execute = lambda post: (200, b"[" * 200000, 0)
        self.assert_unknown_and_stopped(self.run_runner(self.DEFS, overrides=self.OV))

    def test_a_memory_error_while_sending_is_dispatch_unknown(self):
        class Client:
            def execute_instruction(self, *a, **k):
                raise MemoryError("oom")

        d = ir.Definition(id="g", plugin="p", action="a", type="action", platforms=[], parameters={},
                          result_columns=[], approval_mode="auto", risk="destructive", file="g.yaml")
        control = ir.RunControl()
        out = ir.exercise(Client(), d, {"g": {}}, 5, AGENT, "linux", NullManifest(), control)
        self.assertEqual((out.dispatch_unknown, control.stop.is_set()), (True, True))

    def test_a_redirect_is_not_followed_and_stops_the_run(self):
        self.fake.execute = lambda post: (302, b"", 0)
        self.fake.execute_headers = {"Location": self.fake.url + "/api/redirected"}
        r = self.run_runner(self.DEFS, overrides=self.OV)
        out = r.outcome("t.d0")
        self.assertEqual((out["status"], out["dispatch_unknown"]), ("error", True))
        self.assertIn("HTTP 302", out["note"])
        self.assertEqual((r.rc, self.fake.posted_ids(), self.fake.redirect_hits), (1, ["t.d0"], 0))

    def test_a_redirect_is_not_followed_for_an_untargeted_row_either(self):
        self.fake.execute = lambda post: (302, b"", 0)
        self.fake.execute_headers = {"Location": self.fake.url + "/api/redirected"}
        r = self.run_runner([definition("t.safe", "safe")], risks=("safe",), targeted=False)
        self.assertEqual(r.outcome("t.safe")["status"], "fail")
        self.assertEqual(self.fake.redirect_hits, 0)

    def test_any_2xx_other_than_200_and_202_is_dispatch_unknown(self):
        for code in (201, 204, 206):
            with self.subTest(code=code):
                self.fake.posts.clear()
                self.fake.execute = lambda post, code=code: (code, b"" if code == 204 else b"{}", 0)
                self.assert_unknown_and_stopped(self.run_runner(self.DEFS, overrides=self.OV))

    def test_a_201_with_ids_is_dispatch_unknown_and_keeps_them(self):
        self.fake.execute = lambda post: (201, b'{"command_id": "c9", "execution_id": "e9"}', 0)
        r = self.run_runner(self.DEFS, overrides=self.OV)
        out = r.outcome("t.d0")
        self.assertEqual((out["dispatch_unknown"], out["command_id"], out["execution_id"]),
                         (True, "c9", "e9"))

    def test_dispatch_unknown_after_an_accepted_post_keeps_the_ids(self):
        self.fake.execute = lambda post: (200, b'{"command_id": "c1", "execution_id": "e1"}', 0)
        self.fake.responses_raw = b'{"responses": null}'
        r = self.run_runner(self.DEFS, overrides=self.OV)
        out = r.outcome("t.d0")
        self.assertEqual((out["dispatch_unknown"], out["command_id"], out["execution_id"]),
                         (True, "c1", "e1"))

    def test_the_manifest_records_what_the_server_answered(self):
        codes = {"t.d0": (200, {"command_id": "c0", "execution_id": "e0"}),
                 "t.d1": (202, {"status": "pending_approval", "approval_id": "ap1"}),
                 "t.d2": (400, {"error": {"code": 400, "message": "bad"}})}
        self.fake.execute = lambda post: (codes[post["id"]][0], json.dumps(codes[post["id"]][1]).encode(), 0)
        r = self.run_runner(self.DEFS, overrides=self.OV)
        events = [(m["event"], m.get("id")) for m in r.manifest]
        self.assertEqual(events[0][0], "run-start")
        for i in range(3):   # a dispatch line is always followed by its accepted line
            self.assertLess(events.index(("dispatch", f"t.d{i}")), events.index(("accepted", f"t.d{i}")))
        acc = {m["id"]: m for m in r.manifest if m["event"] == "accepted"}
        self.assertEqual((acc["t.d0"]["http"], acc["t.d0"]["command_id"], acc["t.d0"]["execution_id"]),
                         (200, "c0", "e0"))
        self.assertEqual((acc["t.d1"]["http"], acc["t.d1"]["approval_id"]), (202, "ap1"))
        self.assertEqual(acc["t.d2"]["http"], 400)
        self.assertRegex(acc["t.d0"]["ts"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")

    def test_each_dispatch_is_announced_before_the_post(self):
        r = self.run_runner(self.DEFS, overrides=self.OV)
        for i in range(3):
            self.assertIn(f"dispatching t.d{i} ({i + 1}/3)", r.out)

    def test_skip_unknown_and_stopped_metrics_are_recorded(self):
        self.fake.responses_raw = b'{"responses": null}'
        self.run_runner(self.DEFS, overrides={"t.d0": {}, "t.d1": {}})
        got = {a[2]: a[3] for a in self.metrics}
        self.assertEqual((got["instructions_dispatch_unknown"], got["instructions_stopped"]), (1, 1))
        self.assertEqual(got["instructions_skipped"], 2)   # d1 stopped, d2 has no override


class UnrecognisedRows(RunnerCase):
    DEFS = [definition(f"t.d{i}", "destructive") for i in range(3)]
    OV = {f"t.d{i}": {} for i in range(3)}

    def test_odd_rows_fail_the_row_and_stop_the_run(self):
        cases = {"not an object": ["x"], "status 9": [row(status=9)], "status string": [dict(row(), status="ok")],
                 "bool status": [dict(row(), status=True)], "other agent": [row(agent_id="someone-else")],
                 "negative status": [row(status=-1)],
                 "error_detail missing": [{k: v for k, v in row().items() if k != "error_detail"}],
                 "error_detail null": [dict(row(), error_detail=None)],
                 "error_detail object": [dict(row(), error_detail={"message": "boom"})],
                 "error_detail number": [dict(row(), error_detail=7)]}
        for label, rows in cases.items():
            with self.subTest(label):
                self.fake.posts.clear()
                self.fake.polls = lambda cid, n, rows=rows: rows
                r = self.run_runner(self.DEFS, overrides=self.OV)
                self.assertEqual((r.rc, self.fake.posted_ids()), (1, ["t.d0"]))
                self.assertEqual(r.outcome("t.d0")["status"], "fail")
                self.assertIn("unrecognised response row", r.outcome("t.d0")["note"])
                self.assertEqual(r.outcome("t.d1")["note"], "stopped: unrecognised response row")

    def test_a_whitespace_only_error_detail_is_an_error_detail(self):
        self.fake.polls = lambda cid, n: [row(error_detail="   ")]
        r = self.run_runner(self.DEFS, overrides=self.OV)
        out = r.outcome("t.d0")
        self.assertEqual(out["status"], "fail")
        self.assertIn("error_detail=", out["note"])
        self.assertNotIn("unrecognised", out["note"])   # a known outcome: the run goes on
        self.assertEqual(len(self.fake.posts), 3)

    def test_a_row_without_an_agent_id_is_tolerated(self):
        no_agent = row()
        del no_agent["agent_id"]
        self.fake.polls = lambda cid, n: [no_agent]
        r = self.run_runner(self.DEFS, overrides=self.OV)
        self.assertEqual(r.rc, 0, r.err)
        self.assertEqual(len(self.fake.posts), 3)


class OutputTargetPlanting(RunnerCase):
    """Things planted at an untargeted --output after the pre-flight."""

    def run_untargeted(self, output):
        with mock.patch.object(ir, "check_output_writable", return_value=""):
            return self.run_runner([definition("t.safe", "safe")], risks=("safe",), targeted=False,
                                   extra=["--output", str(output)])

    @unittest.skipUnless(hasattr(os, "link"), "needs hard links")
    def test_a_hard_link_to_another_file_is_not_truncated(self):
        victim = self.tmp / "victim.txt"
        victim.write_text("precious " * 50)
        planted = self.tmp / "linked.json"
        os.link(victim, planted)
        r = self.run_untargeted(planted)
        self.assertEqual(victim.read_text(), "precious " * 50)
        self.assertIn("warning: could not write --output", r.err)
        self.assertIn("single link", r.err)
        self.assertEqual(r.rc, 0, r.err)

    def test_a_regular_single_link_file_is_truncated_and_rewritten(self):
        existing = self.tmp / "regular.json"
        existing.write_text("y" * 20000)
        r = self.run_untargeted(existing)
        self.assertEqual(r.rc, 0, r.err)
        self.assertEqual(json.loads(existing.read_text())["summary"]["pass"], 1)

    @unittest.skipUnless(hasattr(os, "mkfifo") and hasattr(os, "O_NONBLOCK"), "needs mkfifo")
    def test_a_fifo_planted_after_the_preflight_does_not_block(self):
        fifo = self.tmp / "planted.fifo"
        os.mkfifo(fifo)
        # If the open blocked, this opens the read end after 3 s so the test fails instead of hanging.
        unblock = threading.Timer(3, lambda: os.close(os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)))
        unblock.start()
        self.addCleanup(unblock.cancel)
        t0 = time.monotonic()
        r = self.run_untargeted(fifo)
        self.assertLess(time.monotonic() - t0, 2.0)
        self.assertIn("warning: could not write --output", r.err)
        self.assertEqual(r.rc, 0, r.err)

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW") and hasattr(os, "symlink"), "needs O_NOFOLLOW")
    def test_a_symlink_planted_after_the_preflight_is_not_followed_untargeted(self):
        victim = self.tmp / "victim.txt"
        victim.write_text("keep")
        link = self.tmp / "out_link.json"
        os.symlink(victim, link)
        r = self.run_untargeted(link)
        self.assertEqual(victim.read_text(), "keep")
        self.assertIn("warning: could not write --output", r.err)


@unittest.skipIf(sys.platform == "win32", "os.kill(SIGINT/SIGTERM) semantics")
@unittest.skipUnless(threading.current_thread() is threading.main_thread(), "signals need the main thread")
class DoubleSignal(RunnerCase):
    DEFS = [definition("t.d0", "destructive")]
    OV = {"t.d0": {}}
    TRIALS = 10

    def trial(self, first, second):
        self.fake.posts.clear()
        self.fake.execute = lambda post: (200, json.dumps({"command_id": "c", "agents_reached": 1}).encode(), 0.15)

        def send():
            deadline = time.monotonic() + 5
            while not self.fake.posts and time.monotonic() < deadline:
                time.sleep(0.001)
            os.kill(os.getpid(), first)
            os.kill(os.getpid(), second)    # no gap at all

        sender = threading.Thread(target=send)
        sender.start()
        r = self.run_runner(self.DEFS, overrides=self.OV)
        sender.join()
        return r

    def test_two_signals_back_to_back_still_exit_130_with_the_output_written(self):
        for first, second in ((signal.SIGINT, signal.SIGTERM), (signal.SIGTERM, signal.SIGINT)):
            for i in range(self.TRIALS):
                with self.subTest(first=first.name, trial=i):
                    r = self.trial(first, second)
                    self.assertEqual(r.rc, 130, r.err)
                    self.assertIsNotNone(r.summary, "--output must be written")
                    # CPython runs pending handlers lowest signal number first, so either may win
                    self.assertIn(r.summary["aborted"], ("SIGINT", "SIGTERM"))
        self.settle()

    def test_the_sigint_handler_is_back_after_an_aborted_run(self):
        sentinel = lambda signum, frame: None   # noqa: E731
        signal.signal(signal.SIGINT, sentinel)
        with self.interrupt_after_posts(1):
            self.fake.execute = lambda post: (200, json.dumps({"command_id": "c", "agents_reached": 1}).encode(), 0.3)
            self.run_runner(self.DEFS, overrides=self.OV)
        self.assertIs(signal.getsignal(signal.SIGINT), sentinel)
        self.assertEqual(ir._GUARD._depth, 0)
        self.settle()


@unittest.skipIf(sys.platform == "win32" or not hasattr(signal, "SIGUSR1"),
                 "POSIX stand-in for Windows SIGBREAK")
@unittest.skipUnless(threading.current_thread() is threading.main_thread(), "signals need the main thread")
class SigbreakRouting(RunnerCase):
    """SIGBREAK exists on Windows only, so the routing is exercised here with SIGUSR1 standing in
    for it: the same main() handler loop and the same name lookup in _raise_interrupt."""
    DEFS = [definition("t.d0", "destructive")]

    def test_a_sigbreak_aborts_with_130_names_it_and_is_restored(self):
        self.fake.execute = lambda post: (200, json.dumps({"command_id": "c", "agents_reached": 1}).encode(), 0.4)
        stand_in = signal.SIGUSR1
        before = signal.getsignal(stand_in)
        self.addCleanup(signal.signal, stand_in, before)

        def send():
            deadline = time.monotonic() + 5
            while not self.fake.posts and time.monotonic() < deadline:
                time.sleep(0.001)
            if self.fake.posts:   # never signal a process that has no handler installed
                os.kill(os.getpid(), stand_in)

        with mock.patch.object(signal, "SIGBREAK", stand_in, create=True):
            sender = threading.Thread(target=send)
            sender.start()
            r = self.run_runner(self.DEFS, overrides={"t.d0": {}})
            sender.join()
        self.assertEqual(r.rc, 130, r.err)
        self.assertEqual(r.summary["aborted"], "SIGBREAK")
        self.assertTrue(r.outcome("t.d0")["note"].startswith("in_flight_unknown"))
        self.assertEqual(signal.getsignal(stand_in), before)
        self.settle()


class RecordGuardedAfterTheLoop(RunnerCase):
    """Once every row is collected a signal must not escape run() before --output is written."""

    def test_the_signal_guard_is_held_when_the_summary_is_built(self):
        seen = []
        real = ir._finish

        def spy(*a, **k):
            seen.append((ir._GUARD._depth, ir._INTERRUPT.get("ignore")))
            return real(*a, **k)

        with mock.patch.object(ir, "_finish", spy):
            r = self.run_runner([definition("t.d0", "destructive")], overrides={"t.d0": {}})
        self.assertEqual(r.rc, 0, r.err)
        self.assertEqual(seen, [(1, "1")])
        self.assertEqual(ir._GUARD._depth, 0)   # and let go again once the record is written
        self.assertNotIn("ignore", ir._INTERRUPT)


@unittest.skipUnless(sys.platform == "win32" and hasattr(signal, "CTRL_BREAK_EVENT"),
                     "Windows console control events")
class WindowsConsoleBreak(RunnerCase):
    """The runner as a real child process, in its own process group, receiving Ctrl-Break.

    os.kill(SIGTERM) terminates a Windows process outright, so the in-process signal tests are
    skipped here. CTRL_BREAK_EVENT is the one console event that can be aimed at a single process
    group, and Python delivers it as SIGBREAK; without a handler it ends the process with no
    --output record.
    """
    DEFS = [definition("t.d0", "destructive")]

    def test_ctrl_break_aborts_with_130_and_writes_the_output(self):
        self.fake.execute = lambda post: (200, json.dumps({"command_id": "c", "agents_reached": 1}).encode(), 3.0)
        content, table = write_content(self.tmp, self.DEFS)
        overrides = self.tmp / "overrides.json"
        overrides.write_text(json.dumps({"t.d0": {}}))
        out = self.tmp / "out.json"
        argv = [sys.executable, str(ROOT / "scripts" / "test" / "instructions_runner.py"),
                "--dashboard", self.fake.url, "--password", "p", "--content-dir", str(content),
                "--risk-table", str(table), "--risks", "destructive", "--output", str(out),
                "--manifest", self.fake.manifest_path, "--poll-timeout", "10",
                "--target-agent-id", AGENT, "--confirm-target", HOSTNAME, "--run-id", RUN_ID,
                "--params-override", str(overrides)]
        env = dict(os.environ, YUZU_TEST_DB=str(self.tmp / "test-runs.db"))
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                env=env, creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
        try:
            deadline = time.monotonic() + 20
            while not self.fake.posts and proc.poll() is None and time.monotonic() < deadline:
                time.sleep(0.05)
            if not self.fake.posts:
                proc.kill()
                self.fail("the dispatch never reached the server; child stderr: "
                          + proc.communicate()[1])
            try:
                proc.send_signal(signal.CTRL_BREAK_EVENT)
            except OSError as e:   # GenerateConsoleCtrlEvent needs a console shared with the child
                self.skipTest(f"no console to deliver CTRL_BREAK_EVENT through: {e}")
            stdout, stderr = proc.communicate(timeout=30)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
        self.assertEqual(proc.returncode, 130, stderr)
        summary = json.loads(out.read_text())
        self.assertEqual(summary["aborted"], "SIGBREAK")
        self.assertIn("aborted (SIGBREAK)", stderr)
        # the dispatch was already sent when the break landed: it is reported, never dropped
        self.assertTrue(summary["outcomes"][0]["note"].startswith("in_flight_unknown"),
                        summary["outcomes"])
        self.settle()


class StopRaceDuringManifestWrite(RunnerCase):
    """A stop requested while the dispatch line is being written must stop that POST too."""
    DEFS = [definition("t.d0", "destructive")]
    OV = {"t.d0": {}}

    def test_begin_dispatch_refuses_once_a_stop_was_requested(self):
        control = ir.RunControl()
        self.assertTrue(control.begin_dispatch("a"))
        control.request_stop("because")
        self.assertFalse(control.begin_dispatch("b"))
        self.assertEqual(control.sent, {"a"})

    class SpyLock:
        """The control's lock with an Event set when a thread starts to acquire it, so a test
        waits for 'is queued on the lock' instead of sleeping and hoping."""

        def __init__(self, real, attempted):
            self.real, self.attempted = real, attempted

        def __enter__(self):
            self.attempted.set()
            return self.real.__enter__()

        def __exit__(self, *exc):
            return self.real.__exit__(*exc)

    def blocked_on_the_lock(self, call, while_queued=None):
        """Run call(control) while the test holds control's lock. Returns (control, outcome):
        the call must have queued on the lock (a call that never takes it fails here), cannot
        have finished while it is held, and has finished once it is released."""
        control = ir.RunControl()
        real, attempted, done = control._lock, threading.Event(), threading.Event()
        control._lock = self.SpyLock(real, attempted)
        result = []

        def worker():
            result.append(call(control))
            done.set()

        with real:
            t = threading.Thread(target=worker)
            t.start()
            self.assertTrue(attempted.wait(10), "the call never tried to take control._lock")
            self.assertFalse(done.is_set(), "the call finished while the lock was held")
            if while_queued:
                while_queued(control)   # state that changes after the call queued, before it runs
        self.assertTrue(done.wait(10), "the call did not finish once the lock was released")
        t.join(10)
        return control, result[0]

    def test_request_stop_and_the_dispatch_claim_serialise_on_one_lock(self):
        control, _ = self.blocked_on_the_lock(lambda c: c.request_stop("because"))
        self.assertTrue(control.stop.is_set())

    def test_begin_dispatch_takes_the_same_lock_before_it_looks_at_the_stop_flag(self):
        control, claimed = self.blocked_on_the_lock(lambda c: c.begin_dispatch("a"))
        self.assertTrue(claimed)
        self.assertEqual(control.sent, {"a"})

    def test_a_stop_that_lands_while_the_claim_is_queued_wins(self):
        # The stop flag is read under the lock: a claim queued behind it sees a stop set meanwhile.
        control, claimed = self.blocked_on_the_lock(lambda c: c.begin_dispatch("a"),
                                                    while_queued=lambda c: c.stop.set())
        self.assertFalse(claimed)
        self.assertEqual(control.sent, set())

    def test_a_not_sent_line_is_written_when_the_manifest_is_still_open(self):
        control = ir.RunControl()

        class StopsAfterTheLine(ir.Manifest):
            def record(self, defn, target, params):
                super().record(defn, target, params)
                control.request_stop("stopped mid-write", "stopped: test")

        class Never:
            def execute_instruction(self, *a, **k):
                raise AssertionError("POST after stop")

        path = self.tmp / "open-manifest.jsonl"
        manifest = StopsAfterTheLine(path, RUN_ID)
        self.addCleanup(manifest.close)
        d = ir.Definition(id="g", plugin="p", action="a", type="action", platforms=[],
                          parameters={}, result_columns=[], approval_mode="auto",
                          risk="destructive", file="g.yaml")
        out = ir.exercise(Never(), d, {"g": {}}, 5, AGENT, "linux", manifest, control)
        self.assertEqual((out.status, out.dispatched, out.note), ("skip", False, "stopped: test"))
        lines = [json.loads(line) for line in path.read_text().splitlines()]
        self.assertEqual([x["event"] for x in lines], ["dispatch", "not-sent"])
        self.assertEqual(lines[1]["id"], "g")
        self.assertEqual(lines[1]["why"], "stopped mid-write")
        self.assertEqual(control.sent, set())

    def test_a_stop_during_the_progress_line_never_posts_and_the_row_says_so(self):
        # say() can block on a stalled stdout; a stop requested while it is blocked must still win,
        # so nothing that can block may sit between the claim and the POST.
        control = ir.RunControl()
        said = []
        path = self.tmp / "print-manifest.jsonl"

        def say_then_stop(*args, **kw):
            said.append(args[0])
            if "dispatching" in args[0]:
                control.request_stop("stopped during the print", "stopped: test")
            if "not dispatched" in args[0]:   # a stalled print must not leave the dispatch line open
                on_disk = [json.loads(line)["event"] for line in path.read_text().splitlines()]
                self.assertEqual(on_disk, ["dispatch", "not-sent"], "not-sent must precede the print")

        class Never:
            def execute_instruction(self, *a, **k):
                raise AssertionError("POST after stop")

        manifest = ir.Manifest(path, RUN_ID)
        self.addCleanup(manifest.close)
        d = ir.Definition(id="g", plugin="p", action="a", type="action", platforms=[],
                          parameters={}, result_columns=[], approval_mode="auto",
                          risk="destructive", file="g.yaml")
        with mock.patch.object(ir, "say", say_then_stop):
            out = ir.exercise(Never(), d, {"g": {}}, 5, AGENT, "linux", manifest, control)
        self.assertEqual((out.status, out.dispatched, out.note), ("skip", False, "stopped: test"))
        self.assertEqual(control.sent, set())
        self.assertEqual(len(said), 2, said)
        self.assertIn("dispatching g (1/", said[0])
        self.assertIn("g (1) not dispatched", said[1])
        self.assertEqual(control.next_dispatch(), 2, "the number the losing row consumed was reused")
        events = [json.loads(line)["event"] for line in path.read_text().splitlines()]
        self.assertEqual(events, ["dispatch", "not-sent"])

    def test_an_interrupt_during_the_manifest_write_never_posts(self):
        entered, release, decided = threading.Event(), threading.Event(), threading.Event()
        real_record, real_begin = ir.Manifest.record, ir.RunControl.begin_dispatch
        verdict = []

        def stalled_record(manifest, defn, target, params):
            real_record(manifest, defn, target, params)   # the line is written, then fsync stalls
            entered.set()
            release.wait(10)

        def spy_begin(control, def_id):
            verdict.append(real_begin(control, def_id))
            decided.set()
            return verdict[-1]

        real_wait, state = ir.concurrent.futures.wait, {"raised": False}

        def wait(fs, timeout=None, return_when=ir.concurrent.futures.FIRST_COMPLETED):
            if not state["raised"]:
                self.assertTrue(entered.wait(10), "the worker never reached the manifest write")
                state["raised"] = True
                raise KeyboardInterrupt
            return real_wait(fs, timeout=timeout, return_when=return_when)

        with mock.patch.object(ir.Manifest, "record", stalled_record), \
                mock.patch.object(ir.RunControl, "begin_dispatch", spy_begin), \
                mock.patch.object(ir.concurrent.futures, "wait", wait):
            r = self.run_runner(self.DEFS, overrides=self.OV)
            self.assertEqual(r.rc, 130, r.err)
            out = r.outcome("t.d0")
            self.assertEqual((out["status"], out["dispatched"]), ("skip", False))
            self.assertEqual(self.fake.posts, [])
            release.set()                   # the stalled write finishes after the run reported
            self.assertTrue(decided.wait(10), "the worker never reached the dispatch claim")
        self.settle()
        self.assertEqual(verdict, [False])
        self.assertEqual(self.fake.posts, [], "a POST left after the abort was reported")
        # the manifest was closed by the abort, so only the attempt line exists
        events = [json.loads(line)["event"] for line in Path(self.fake.manifest_path).read_text().splitlines()]
        self.assertEqual(events, ["run-start", "dispatch"])


class RemainingIdsCap(RunnerCase):
    def test_more_than_30_not_started_ids_show_30_and_a_count(self):
        defs = [definition(f"t.d{i:02d}", "destructive") for i in range(33)]
        self.fake.polls = lambda cid, n: []
        r = self.run_runner(defs, overrides={d["id"]: {} for d in defs}, extra=["--poll-timeout", "1"])
        line = next(ln for ln in r.err.splitlines() if "not started:" in ln)
        ids = line.split("not started: ", 1)[1].split(" (+")[0].split(", ")
        self.assertEqual((len(ids), ids[0], ids[-1]), (30, "t.d01", "t.d30"))
        self.assertIn("(+2 more)", line)


class OutputHardening(RunnerCase):
    DEFS = [definition("t.d0", "destructive")]
    OV = {"t.d0": {}}

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW") and hasattr(os, "symlink"), "needs O_NOFOLLOW")
    def test_a_symlink_planted_after_the_preflight_is_not_followed(self):
        victim = self.tmp / "victim.txt"
        victim.write_text("keep")
        link = self.tmp / "out_link.json"
        os.symlink(victim, link)
        with mock.patch.object(ir, "check_output_writable", return_value=""):
            r = self.run_runner(self.DEFS, overrides=self.OV, extra=["--output", str(link)])
        self.assertEqual(victim.read_text(), "keep")
        self.assertIn("warning: could not write --output", r.err)
        self.assertEqual(r.rc, 0, r.err)

    @unittest.skipIf(sys.platform == "win32", "POSIX file modes")
    def test_the_output_is_created_owner_only(self):
        self.run_runner(self.DEFS, overrides=self.OV)
        self.assertEqual(stat.S_IMODE(os.stat(self.tmp / "out.json").st_mode), 0o600)

    def test_a_targeted_run_refuses_an_existing_output(self):
        existing = self.tmp / "earlier.json"
        existing.write_text('{"earlier": "run"}')
        r = self.run_runner(self.DEFS, overrides=self.OV, extra=["--output", str(existing)])
        self.assertEqual((r.rc, self.fake.logins, self.fake.posts), (2, 0, []))
        self.assertIn("rename it first", r.err)
        self.assertEqual(existing.read_text(), '{"earlier": "run"}')

    def test_an_untargeted_run_may_overwrite_its_output(self):
        existing = self.tmp / "earlier.json"
        existing.write_text("old")
        r = self.run_runner([definition("t.safe", "safe")], risks=("safe",), targeted=False,
                            extra=["--output", str(existing)])
        self.assertEqual(r.rc, 0, r.err)
        self.assertIn('"outcomes"', existing.read_text())

    @unittest.skipIf(sys.platform == "win32", "hard links and file modes")
    def test_a_file_planted_after_the_preflight_is_not_written_by_a_targeted_run(self):
        victim = self.tmp / "victim.txt"
        victim.write_text("keep")
        planted = self.tmp / "planted.json"
        os.link(victim, planted)   # a regular file (a hard link to the victim) appears after the check
        with mock.patch.object(ir, "check_output_writable", return_value=""):
            r = self.run_runner(self.DEFS, overrides=self.OV, extra=["--output", str(planted)])
        self.assertEqual(victim.read_text(), "keep")
        self.assertIn("warning: could not write --output", r.err)
        self.assertEqual(r.rc, 0, r.err)

    def test_an_untargeted_run_truncates_a_longer_existing_output(self):
        existing = self.tmp / "long.json"
        existing.write_text("x" * 20000)
        r = self.run_runner([definition("t.safe", "safe")], risks=("safe",), targeted=False,
                            extra=["--output", str(existing)])
        self.assertEqual(r.rc, 0, r.err)
        self.assertEqual(json.loads(existing.read_text())["summary"]["pass"], 1)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs mkfifo")
    def test_a_fifo_or_directory_output_is_refused_without_being_opened(self):
        fifo = self.tmp / "out.fifo"
        os.mkfifo(fifo)
        for path in (fifo, self.tmp):
            with self.subTest(path=path.name):
                r = self.run_runner(self.DEFS, overrides=self.OV, extra=["--output", str(path)])
                self.assertEqual((r.rc, self.fake.logins, self.fake.posts), (2, 0, []))
                self.assertIn("not a regular file", r.err)

    @unittest.skipIf(sys.platform == "win32", "os.kill(SIGINT) semantics")
    @unittest.skipUnless(threading.current_thread() is threading.main_thread(), "signals need the main thread")
    def test_a_second_sigint_during_the_abort_handler_still_writes_the_output(self):
        self.fake.execute = lambda post: (200, json.dumps({"command_id": "c", "agents_reached": 1}).encode(), 1.2)
        real = ir.concurrent.futures.ThreadPoolExecutor.shutdown

        def shutdown_then_signal(self_, *a, **k):
            os.kill(os.getpid(), signal.SIGINT)    # lands inside the abort handler
            time.sleep(0.05)
            return real(self_, *a, **k)

        with self.interrupt_after_posts(1), \
                mock.patch.object(ir.concurrent.futures.ThreadPoolExecutor, "shutdown", shutdown_then_signal):
            r = self.run_runner(self.DEFS * 1, overrides=self.OV)
        self.assertEqual(r.rc, 130)
        self.assertEqual(r.summary["aborted"], "SIGINT")
        self.settle()

    @unittest.skipUnless(threading.current_thread() is threading.main_thread(), "signals need the main thread")
    def test_signal_handlers_are_back_before_the_metrics_and_the_summary_lines(self):
        sentinel = lambda signum, frame: None   # noqa: E731
        self.addCleanup(signal.signal, signal.SIGINT, signal.getsignal(signal.SIGINT))
        signal.signal(signal.SIGINT, sentinel)
        seen = {"write": None, "metric": [], "say": []}
        real_write, real_say = ir.write_output, ir.say

        def write(*a, **k):
            seen["write"] = signal.getsignal(signal.SIGINT)
            return real_write(*a, **k)

        def metric(*a, **k):
            seen["metric"].append(signal.getsignal(signal.SIGINT))

        def say(*a, **k):
            seen["say"].append(signal.getsignal(signal.SIGINT))
            return real_say(*a, **k)

        with mock.patch.object(ir, "write_output", write), mock.patch.object(ir, "db_record_metric", metric), \
                mock.patch.object(ir, "say", say):
            r = self.run_runner(self.DEFS, overrides=self.OV)
        self.assertEqual(r.rc, 0, r.err)
        self.assertIs(seen["write"], signal.SIG_IGN)
        # the handler in effect for the metrics and the summary is main()'s routing handler, not
        # the guard's SIG_IGN; the caller's handler is back once main() returns
        self.assertTrue(seen["metric"] and all(h is ir._raise_interrupt for h in seen["metric"]))
        self.assertTrue(seen["say"] and all(h is ir._raise_interrupt for h in seen["say"][-3:]))
        self.assertIs(signal.getsignal(signal.SIGINT), sentinel)

    def test_output_may_not_be_the_manifest_under_another_spelling(self):
        (self.tmp / "sub").mkdir()
        alias = str(self.tmp / "sub" / ".." / "manifest.jsonl")
        r = self.run_runner(self.DEFS, overrides=self.OV, extra=["--output", alias])
        self.assertEqual((r.rc, self.fake.logins, self.fake.posts), (2, 0, []))
        self.assertIn("same file", r.err)

    def test_output_may_not_be_the_default_manifest(self):
        default = self.tmp / f"instructions-runner-{RUN_ID}.manifest.jsonl"
        with mock.patch("pathlib.Path.cwd", return_value=self.tmp):
            r = self.run_runner(self.DEFS, overrides=self.OV, with_manifest=False,
                                extra=["--output", str(default)])
        self.assertEqual((r.rc, self.fake.logins, self.fake.posts), (2, 0, []))
        self.assertIn("same file", r.err)

    def test_output_may_not_be_the_manifest(self):
        r = self.run_runner(self.DEFS, overrides=self.OV, extra=["--output", self.fake.manifest_path])
        self.assertEqual((r.rc, self.fake.logins, self.fake.posts), (2, 0, []))
        self.assertIn("--output and --manifest are the same file", r.err)

    def test_a_dead_stdout_costs_nothing(self):
        class Dead(io.StringIO):
            def write(self, text):
                raise BrokenPipeError("closed")

        r = self.run_runner(self.DEFS, overrides=self.OV, stdout=Dead())
        self.assertEqual(r.rc, 0, r.err)
        self.assertEqual(r.summary["outcomes"][0]["status"], "pass")
        self.assertIn("instructions_pass", [a[2] for a in self.metrics])

    @unittest.skipIf(sys.platform == "win32", "os.kill(SIGINT) semantics")
    @unittest.skipUnless(threading.current_thread() is threading.main_thread(), "signals need the main thread")
    def test_a_second_interrupt_while_the_summary_is_written_is_ignored(self):
        before = signal.getsignal(signal.SIGINT)
        with ir._GUARD:
            os.kill(os.getpid(), signal.SIGINT)     # would raise KeyboardInterrupt otherwise
            time.sleep(0.05)
            ir._raise_interrupt(signal.SIGTERM, None)  # and so is a SIGTERM
        self.assertEqual(signal.getsignal(signal.SIGINT), before)
        ir._INTERRUPT.clear()
        with self.assertRaises(KeyboardInterrupt):
            ir._raise_interrupt(signal.SIGTERM, None)

    def test_outcomes_are_recorded_in_submission_order(self):
        defs = [definition(f"t.s{i}", "safe") for i in range(6)]
        self.fake.execute = lambda post: (200, json.dumps({"command_id": "c", "agents_reached": 1}).encode(),
                                          (5 - int(post["id"][-1])) * 0.05)
        r = self.run_runner(defs, risks=("safe",), targeted=False, extra=["--parallelism", "4"])
        self.assertEqual([o["id"] for o in r.summary["outcomes"]], [d["id"] for d in defs])


class EscapingAndFinalPoll(RunnerCase):
    def test_the_agent_os_in_a_skip_warning_is_escaped(self):
        self.fake.agents = [dict(self.fake.agents[0], os="li\x1bnux")]
        defs = [definition("t.clear", "destructive", platforms=["windows"]),
                definition("t.ok", "destructive", platforms=["li\x1bnux"])]
        r = self.run_runner(defs, overrides={"t.clear": {}, "t.ok": {}})
        self.assertNotIn("\x1b", r.out + r.err)
        self.assertIn("warning: override for t.clear skipped: target os=li\\x1bnux", r.err)

    def test_a_definition_id_with_a_control_character_is_escaped_in_the_warning(self):
        evil = "t.\x1bclear"
        defs = [definition(evil, "destructive", platforms=["windows"]), definition("t.ok", "destructive")]
        r = self.run_runner(defs, overrides={evil: {}, "t.ok": {}})
        self.assertNotIn("\x1b", r.out + r.err)
        self.assertIn("override for t.\\x1bclear skipped", r.err)

    def test_the_banner_dashboard_is_escaped(self):
        # urllib will not send a control character, so a stub client stands in for the server and
        # the --dashboard value (a path that survives redact_url) reaches the banner.
        class Stub:
            def __init__(self, *a, **k):
                pass

            def login(self, user, password):
                pass

            def list_agents(self):
                return [{"agent_id": AGENT, "hostname": HOSTNAME, "os": "linux", "agent_version": "1"}]

            def execute_instruction(self, def_id, params, agent_ids=None):
                return 200, {"command_id": "c", "agents_reached": 1}

            def get_responses(self, command_id):
                return {"responses": [row()]}

        with mock.patch.object(ir, "YuzuClient", Stub):
            r = self.run_runner([definition("t.clear", "destructive")], overrides={"t.clear": {}},
                                dashboard="http://127.0.0.1:8080/p\x1bq")
        self.assertEqual(r.rc, 0, r.err)
        self.assertNotIn("\x1b", r.out + r.err)
        self.assertIn("dashboard=http://127.0.0.1:8080/p\\x1bq ", r.out)

    def test_one_final_poll_after_the_deadline_catches_a_late_result(self):
        now = [0.0]
        calls = []

        class Client:
            def execute_instruction(self, *a, **k):
                return 200, {"command_id": "c", "agents_reached": 1}

            def get_responses(self, command_id):
                calls.append(now[0])
                return {"responses": [row()] if now[0] >= 1.0 else []}

        def sleep(seconds):
            now[0] += 0.3

        d = ir.Definition(id="g", plugin="p", action="a", type="action", platforms=[], parameters={},
                          result_columns=[], approval_mode="auto", risk="destructive", file="g.yaml")
        with mock.patch.object(ir.time, "monotonic", lambda: now[0]), mock.patch.object(ir.time, "sleep", sleep):
            out = ir.exercise(Client(), d, {"g": {}}, 1.0, AGENT, "linux", NullManifest(),
                              ir.RunControl(poll_explicit=True))
        self.assertEqual(out.status, "pass")
        self.assertGreaterEqual(calls[-1], 1.0)   # the last look was after the deadline

    def test_a_poll_that_itself_crosses_the_deadline_is_followed_by_one_more(self):
        now = [0.0]
        calls = []

        class Client:
            def execute_instruction(self, *a, **k):
                return 200, {"command_id": "c", "agents_reached": 1}

            def get_responses(self, command_id):
                now[0] += 0.3          # every poll takes 0.3 s; the 4th ends past the 1.0 s deadline
                calls.append(len(calls) + 1)
                return {"responses": [row()] if len(calls) >= 5 else []}

        d = ir.Definition(id="g", plugin="p", action="a", type="action", platforms=[], parameters={},
                          result_columns=[], approval_mode="auto", risk="destructive", file="g.yaml")
        with mock.patch.object(ir.time, "monotonic", lambda: now[0]), \
                mock.patch.object(ir.time, "sleep", lambda seconds: None):
            out = ir.exercise(Client(), d, {"g": {}}, 1.0, AGENT, "linux", NullManifest(),
                              ir.RunControl(poll_explicit=True))
        self.assertEqual((out.status, calls), ("pass", [1, 2, 3, 4, 5]))


class QESurvivors(RunnerCase):
    def test_the_http_error_body_is_closed_after_a_poll(self):
        closed = []

        class Err(ir.urllib.error.HTTPError):
            def close(self):
                closed.append(1)
                super().close()

        def boom(req, timeout=None):
            raise Err("u", 403, "forbidden", {}, io.BytesIO(
                b'{"error": {"code": 403, "message": "denied", "permission": "Response:Read"}}'))

        c = ir.YuzuClient("http://127.0.0.1:1")
        c.opener = mock.Mock(open=boom)
        out = c.get_responses("c1")
        self.assertEqual((out["code"], out["permission"], closed), (403, "Response:Read", [1]))
        self.assertEqual(out["error"], "HTTP 403 denied")

    def test_a_mixed_run_whose_safe_row_is_skipped_by_platform_counts_only_targeted_skips(self):
        other = "windows" if ir.HOST != "windows" else "linux"
        defs = [definition("t.safe", "safe", platforms=[other]),
                definition("t.d0", "destructive"), definition("t.d1", "destructive")]
        self.fake.execute = lambda post: (202, b'{"status": "pending_approval", "approval_id": "a"}', 0)
        r = self.run_runner(defs, risks=("safe", "destructive"), overrides={"t.d0": {}, "t.d1": {}})
        self.assertEqual(r.rc, 1)
        self.assertIn("no destructive/forensic row was executed (2 pending_approval, 0 skipped)", r.err)

    def test_a_refusal_sequence_with_a_coded_non_refusal_in_it_does_not_stop(self):
        def script(cid, n):
            if n in (1, 2, 4):
                return 403, b'{"error": {"code": 403, "message": "no"}}'
            if n == 3:
                return 500, b'{"error": {"code": 500, "message": "boom"}}'
            return 200, json.dumps({"responses": [row()]}).encode()

        self.fake.poll_script = script
        r = self.run_runner([definition("t.d0", "destructive")], overrides={"t.d0": {}})
        self.assertEqual((r.rc, r.summary["stop_reason"]), (0, ""))


class Grading(unittest.TestCase):
    """exercise() against the REAL response row shape."""

    def setUpQuiet(self):
        quiet = contextlib.redirect_stdout(io.StringIO())
        quiet.__enter__()
        self.addCleanup(quiet.__exit__, None, None, None)

    class Client:
        def __init__(self, polls):
            self.polls, self.n = polls, 0

        def execute_instruction(self, def_id, params, agent_ids=None):
            return 200, {"command_id": "c", "agents_reached": 1}

        def get_responses(self, command_id):
            rows = self.polls[min(self.n, len(self.polls) - 1)]
            self.n += 1
            return {"responses": rows}

    def setUp(self):
        self.setUpQuiet()
        p = mock.patch.object(ir, "POLL_INTERVAL_S", 0.01)
        p.start()
        self.addCleanup(p.stop)

    def grade(self, risk, *polls, timeout=30):
        d = ir.Definition(id="g", plugin="p", action="a", type="action", platforms=[], parameters={},
                          result_columns=[], approval_mode="auto", risk=risk, file="g.yaml")
        return ir.exercise(self.Client(list(polls)), d, {"g": {}}, timeout, AGENT, "linux", NullManifest(),
                           ir.RunControl(poll_explicit=True))

    def test_success_with_no_error_detail_passes(self):
        for risk in ("destructive", "forensic"):
            for output in ("x", ""):
                with self.subTest(risk=risk, output=output):
                    self.assertEqual(self.grade(risk, [row(output=output)]).status, "pass")

    def test_failure_timeout_and_rejected_fail_with_or_without_output(self):
        for status, name in ((FAILURE, "FAILURE"), (TIMEOUT, "TIMEOUT"), (REJECTED, "REJECTED")):
            for output in ("", "some output"):
                for risk in ("destructive", "forensic"):
                    with self.subTest(status=name, output=output, risk=risk):
                        out = self.grade(risk, [row(status=status, output=output)])
                        self.assertEqual(out.status, "fail")
                        self.assertIn(name, out.note)

    def test_success_with_an_error_detail_fails_and_names_it(self):
        out = self.grade("destructive", [row(error_detail="plugin said no\x1b[2J")])
        self.assertEqual(out.status, "fail")
        self.assertIn("plugin said no", out.note)
        self.assertNotIn("\x1b", out.note)

    def test_running_then_success_passes_after_waiting(self):
        out = self.grade("destructive", [row(status=RUNNING, output="part")], [row(status=RUNNING)],
                         [row(status=SUCCESS)])
        self.assertEqual(out.status, "pass")

    def test_a_targeted_row_gets_the_longer_poll_timeout_but_a_safe_row_does_not(self):
        slow = [[row(status=RUNNING)]] * 60 + [[row(status=SUCCESS)]]  # ~0.6 s at 0.01 s per poll
        d = ir.Definition(id="g", plugin="p", action="a", type="action", platforms=[], parameters={},
                          result_columns=[], approval_mode="auto", risk="destructive", file="g.yaml")
        out = ir.exercise(self.Client(list(slow)), d, {"g": {}}, 0.3, AGENT, "linux", NullManifest(),
                          None, 5)
        self.assertEqual(out.status, "pass")
        out = ir.exercise(self.Client(list(slow)), d, {"g": {}}, 0.3, AGENT, "linux", NullManifest())
        self.assertEqual(out.status, "fail")

    def test_a_safe_row_never_gets_the_targeted_timeout(self):
        class Quiet:
            n = 0

            def execute_instruction(self, *a, **k):
                return 200, {"command_id": "c", "agents_reached": 1}

            def get_responses(self, command_id):
                Quiet.n += 1
                return {"responses": [] if Quiet.n < 60 else [row()]}

        d = ir.Definition(id="g", plugin="p", action="a", type="action", platforms=[], parameters={},
                          result_columns=[], approval_mode="auto", risk="safe", file="g.yaml")
        out = ir.exercise(Quiet(), d, {}, 0.3, AGENT, "linux", None, None, 5)
        self.assertEqual(out.status, "fail")
        self.assertIn("no response within 0.3s", out.note)

    def test_the_poll_timeout_is_always_named_in_a_deadline_note(self):
        d = ir.Definition(id="g", plugin="p", action="a", type="action", platforms=[], parameters={},
                          result_columns=[], approval_mode="auto", risk="destructive", file="g.yaml")
        for explicit, want in ((True, "(--poll-timeout)"), (False, "raise --poll-timeout")):
            out = ir.exercise(self.Client([[]]), d, {"g": {}}, 0.3, AGENT, "linux", NullManifest(),
                              ir.RunControl(poll_explicit=explicit))
            self.assertIn(want, out.note)

    def test_running_forever_fails_when_the_deadline_passes(self):
        out = self.grade("destructive", [row(status=RUNNING, output="part")], timeout=0.3)
        self.assertEqual(out.status, "fail")
        self.assertIn("still running after 0.3s", out.note)
        self.assertIn("may still be executing", out.note)

    def test_one_agent_still_running_or_failed_among_successes_fails(self):
        done, running = row(), row(status=RUNNING)
        self.assertEqual(self.grade("destructive", [done, running], timeout=0.3).status, "fail")
        self.assertEqual(self.grade("destructive", [done, row(status=FAILURE)]).status, "fail")

    def test_no_rows_at_all_fails(self):
        out = self.grade("forensic", [], timeout=0.3)
        self.assertEqual(out.status, "fail")
        self.assertIn("no response rows within 0.3s (--poll-timeout)", out.note)

    def test_a_status_that_is_not_the_wire_integer_never_passes(self):
        for resp in ({"status": "ok", "output": "x"}, {"status": None}, {"status": True},
                     {"status": "error", "output": ""}, {"status": 1, "rc": 3}, "not-an-object"):
            with self.subTest(resp=resp):
                self.assertEqual(self.grade("destructive", [resp]).status, "fail")

    def test_the_real_shape_probe_each_non_success_status_with_empty_output_fails(self):
        for status in (FAILURE, TIMEOUT, REJECTED):
            self.assertEqual(self.grade("destructive", [row(status=status, output="")]).status, "fail")
        self.assertEqual(self.grade("destructive", [row(status=RUNNING, output="part")], timeout=0.3).status, "fail")



class RunWiring(unittest.TestCase):
    """qe's F3: run() must thread the target to exercise() (a mutant dropping it survives
    every test that calls exercise() directly)."""

    class FakeClient:
        calls = []

        def __init__(self, *a, **k):
            pass

        def login(self, user, password):
            pass

        def list_agents(self):
            return [{"agent_id": AGENT, "hostname": HOSTNAME, "os": "linux", "agent_version": "1"}]

        def execute_instruction(self, def_id, params, agent_ids=None):
            RunWiring.FakeClient.calls.append((def_id, agent_ids))
            return 200, {"command_id": "c-" + def_id, "agents_reached": 1}

        def get_responses(self, command_id):
            return {"responses": [{**row(), "instruction_id": command_id}]}

    def test_run_threads_the_target_to_opt_in_classes_only(self):
        with tempfile.TemporaryDirectory(prefix="yuzu_test_runner_") as tmp:
            defs = [definition("t.safe", "safe"), definition("t.destructive", "destructive"),
                    definition("t.forensic", "forensic")]
            content, table = write_content(tmp, defs)
            ov = Path(tmp) / "ov.json"
            ov.write_text(json.dumps({"t.destructive": {}, "t.forensic": {}}))
            RunWiring.FakeClient.calls = []
            argv = ["--dashboard", "http://127.0.0.1:8080", "--password", "p",
                    "--content-dir", str(content), "--risk-table", str(table),
                    "--risks", "safe", "destructive", "forensic", "--params-override", str(ov),
                    "--target-agent-id", AGENT, "--confirm-target", HOSTNAME, "--run-id", "r",
                    "--manifest", str(Path(tmp) / "m.jsonl"), "--parallelism", "1"]
            with mock.patch.object(ir, "YuzuClient", RunWiring.FakeClient), \
                    mock.patch.object(ir, "db_record_timing"), mock.patch.object(ir, "db_record_metric"), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(ir.main(argv), 0)
            self.assertEqual(sorted(RunWiring.FakeClient.calls),
                             [("t.destructive", [AGENT]), ("t.forensic", [AGENT]), ("t.safe", None)])


class DashboardUrl(RunnerCase):
    """--dashboard is parsed twice (urlsplit for the loopback check, urllib for the requests) and
    the two disagree on userinfo and a backslash, so neither is accepted."""
    DEFS = [definition("t.clear", "destructive")]

    def test_the_check_accepts_plain_urls_and_refuses_userinfo_and_backslashes(self):
        for url in ("http://127.0.0.1:8080", "https://[::1]:8443/", "http://localhost",
                    "https://example.org/path@not-userinfo"):
            self.assertEqual(ir.dashboard_error(url), "", url)
        self.assertTrue(ir.dashboard_error("http://[::1"))   # urlsplit raises ValueError
        for url in ("http://admin:s3cret@127.0.0.1:8080", "http://evil.com@127.0.0.1:8080",
                    "http://127.0.0.1:8080@evil.com", "http://evil.com\\@127.0.0.1:8080",
                    "http://127.0.0.1\\:8080"):
            msg = ir.dashboard_error(url)
            self.assertTrue(msg, url)
            self.assertNotIn("s3cret", msg)
            self.assertNotIn("evil.com", msg)   # the message is fixed: it never echoes the URL

    def test_a_dashboard_with_userinfo_exits_2_before_login_and_leaks_nothing(self):
        for dashboard in ("http://admin:s3cret@127.0.0.1:1", "http://evil.com\\@127.0.0.1:1"):
            for targeted in (True, False):
                with self.subTest(dashboard=dashboard, targeted=targeted):
                    r = self.run_runner(self.DEFS, overrides={"t.clear": {}}, dashboard=dashboard,
                                        targeted=targeted)
                    self.assertEqual((r.rc, self.fake.logins, self.fake.posts), (2, 0, []))
                    self.assertIn("--dashboard must not", r.err)
                    everything = r.out + r.err + "".join(
                        f.read_text(errors="replace") for f in self.tmp.iterdir() if f.is_file())
                    self.assertNotIn("s3cret", everything)
                    self.assertNotIn("evil.com", everything)


class TimingWritesWaitForDispatch(RunnerCase):
    """db_record_timing is a subprocess of up to 5 s. On the main thread, inside the collect loop,
    the single worker moves on to the next row's claim and POST while a Ctrl-C (which on Windows
    only raises in the main thread) cannot stop it, so the writes wait until dispatch is over."""
    DEFS = [definition(f"t.q{i}", "destructive") for i in range(3)]
    OV = {f"t.q{i}": {} for i in range(3)}

    def test_no_timing_is_written_until_every_post_has_been_made(self):
        self.fake.execute = lambda post: (200, json.dumps({"command_id": "c", "agents_reached": 1}).encode(), 0.1)
        seen = []
        with mock.patch.object(ir, "db_record_timing",
                               lambda root, run_id, gate, step, ms: seen.append((step, len(self.fake.posts)))):
            r = self.run_runner(self.DEFS, overrides=self.OV)
        self.assertEqual(r.rc, 0, r.err)
        self.assertEqual(seen, [(f"t.q{i}", 3) for i in range(3)])

    def test_an_untargeted_run_records_one_timing_per_row_after_dispatch(self):
        defs = [definition(f"t.s{i}", "safe") for i in range(3)]
        self.fake.execute = lambda post: (200, json.dumps({"command_id": "c", "agents_reached": 1}).encode(), 0.05)
        seen = []
        with mock.patch.object(ir, "db_record_timing",
                               lambda root, run_id, gate, step, ms: seen.append((step, len(self.fake.posts)))):
            r = self.run_runner(defs, risks=("safe",), targeted=False,
                                extra=["--run-id", "u1", "--parallelism", "1"])
        self.assertEqual(r.rc, 0, r.err)
        self.assertEqual(sorted(seen), [(f"t.s{i}", 3) for i in range(3)])

    def test_a_signal_while_timings_are_written_ends_the_run_with_130_and_keeps_every_row(self):
        for sig in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(signal=sig.name):
                calls = []

                def timing(root, run_id, gate, step, ms):
                    calls.append(step)
                    if len(calls) == 2:
                        ir._raise_interrupt(sig, None)   # the real handler: sets _INTERRUPT, raises

                with mock.patch.object(ir, "db_record_timing", timing):
                    r = self.run_runner(self.DEFS, overrides=self.OV)
                self.assertEqual(r.rc, 130, r.err)   # as the docs say, for every signal, always
                self.assertEqual(r.summary["aborted"], sig.name)
                self.assertEqual(len(calls), 2)       # the rest of the timings were skipped
                self.assertEqual([o["status"] for o in r.summary["outcomes"]], ["pass"] * 3)
                self.assertIn("interrupted while recording timings", r.err)

    def test_an_aborted_run_writes_no_timings(self):
        self.fake.execute = lambda post: (200, json.dumps({"command_id": "c", "agents_reached": 1}).encode(), 0.3)
        seen = []
        with mock.patch.object(ir, "db_record_timing", lambda *a: seen.append(a)), \
                self.interrupt_after_posts(1):
            r = self.run_runner(self.DEFS, overrides=self.OV)
        self.assertEqual(r.rc, 130)
        self.assertEqual(seen, [])
        self.settle()


class SignalRegistration(unittest.TestCase):
    """Runs on every platform: the Windows leg skips all os.kill tests, and SIGBREAK exists only
    there, so the registration is pinned by recording what main() installs."""

    def test_main_installs_the_one_handler_for_every_abort_signal_that_exists(self):
        installed = []

        def record(sig, handler):
            installed.append((sig, handler))
            return signal.SIG_DFL

        stand_in = 4242   # SIGBREAK where it does not exist; patched in everywhere, never delivered
        with mock.patch.object(signal, "signal", record), \
                mock.patch.object(signal, "SIGBREAK", stand_in, create=True), \
                mock.patch.object(ir, "run", return_value=0):
            self.assertEqual(ir.main(["--dashboard", "http://127.0.0.1:1", "--password", "p"]), 0)
            wanted = {getattr(signal, name) for name in ("SIGINT", "SIGTERM", "SIGBREAK")}
        self.assertEqual({sig for sig, h in installed if h is ir._raise_interrupt}, wanted)
        self.assertIn(stand_in, wanted)

    def test_the_handler_names_sigbreak(self):
        ir._INTERRUPT.clear()
        self.addCleanup(ir._INTERRUPT.clear)
        with mock.patch.object(signal, "SIGBREAK", 4242, create=True):
            with self.assertRaises(KeyboardInterrupt):
                ir._raise_interrupt(4242, None)
        self.assertEqual(ir._INTERRUPT["signal"], "SIGBREAK")


if __name__ == "__main__":
    unittest.main(verbosity=2)
