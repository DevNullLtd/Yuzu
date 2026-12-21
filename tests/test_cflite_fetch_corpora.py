#!/usr/bin/env python3
"""scripts/ci/cflite_fetch_corpora.py and its wiring into the two cflite workflows (#10137).

Runs the real script against a local HTTP server that plays GitHub's artifact
API and, on a second port, the blob storage that downloads redirect to.
"""

import http.server
import io
import json
import os
import pathlib
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
import urllib.parse
import zipfile

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts/ci/cflite_fetch_corpora.py"
WORKFLOWS = ROOT / ".github/workflows"
TOKEN = "test-token"
PLACEHOLDER = "not-a-token-corpora-already-fetched"


def corpus_zip(target, files, member=None, compression=zipfile.ZIP_DEFLATED, padding=0):
    tar_bytes = io.BytesIO()
    with tarfile.open(fileobj=tar_bytes, mode="w") as tar:
        for name, body in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(body)
            tar.addfile(info, io.BytesIO(body))
        if member is not None:
            tar.addfile(member)
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression) as outer:
        outer.writestr(f"cifuzz-corpus-{target}.tar", tar_bytes.getvalue() + bytes(padding))
    return out.getvalue()


class FakeGitHub:
    def __init__(self):
        self.artifacts = {}   # target -> list of artifact records
        self.blobs = {}       # artifact id -> bytes
        self.status = {}      # path prefix -> list of statuses, used up in order
        self.raw_list = None  # overrides every list body
        self.hang = False
        self.release = threading.Event()
        self.requests = []    # (server, path, Authorization)
        fake = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, code, body=b"", location=None, length=None):
                self.send_response(code)
                if location:
                    self.send_header("Location", location)
                self.send_header("Content-Length", str(len(body) if length is None else length))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                blob = self.server is fake.blob
                fake.requests.append(("blob" if blob else "api", self.path,
                                      self.headers.get("Authorization")))
                if fake.hang:
                    fake.release.wait(30)
                    return
                for prefix, codes in fake.status.items():
                    if self.path.startswith(prefix) and codes:
                        self.reply(codes.pop(0))
                        return
                if blob:
                    body = fake.blobs[int(self.path.rsplit("/", 1)[1])]
                    if isinstance(body, tuple):  # (bytes, claimed length)
                        self.reply(200, body[0], length=body[1])
                    else:
                        self.reply(200, body)
                    return
                url = urllib.parse.urlsplit(self.path)
                if url.path.endswith("/zip"):
                    number = url.path.split("/")[-2]
                    self.reply(302, location=f"http://127.0.0.1:{fake.blob.server_port}/{number}")
                    return
                name = urllib.parse.parse_qs(url.query)["name"][0]
                found = fake.artifacts.get(name.removeprefix("cifuzz-corpus-"), [])
                self.reply(200, fake.raw_list if fake.raw_list is not None
                           else json.dumps({"artifacts": found}).encode())

        self.api = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.blob = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        for server in (self.api, self.blob):
            server.daemon_threads = True
            threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()

    def add(self, target, number, blob, created="2026-12-01T00:00:00Z", **changes):
        record = {"id": number, "name": f"cifuzz-corpus-{target}", "expired": False,
                  "created_at": created,
                  "workflow_run": {"head_branch": "dev", "repository_id": 1,
                                   "head_repository_id": 1}}
        record["workflow_run"].update(changes.pop("run", {}))
        record.update(changes)
        self.artifacts.setdefault(target, []).append(record)
        self.blobs[number] = blob

    def close(self):
        self.release.set()
        for server in (self.api, self.blob):
            server.shutdown()
            server.server_close()


class FetchCorpora(unittest.TestCase):
    def setUp(self):
        self.github = FakeGitHub()
        self.addCleanup(self.github.close)
        temp = tempfile.TemporaryDirectory(prefix="yuzu_test_cflite_")
        self.addCleanup(temp.cleanup)
        self.workspace = pathlib.Path(temp.name)
        self.out = self.workspace / "build-out"
        self.out.mkdir()
        self.corpora = self.workspace / "cifuzz-corpus"

    def target(self, name, body=b"\x7fELF LLVMFuzzerTestOneInput", mode=0o755):
        (self.out / name).write_bytes(body)
        (self.out / name).chmod(mode)

    def run_script(self, on_error, budget="60"):
        env = dict(os.environ, GITHUB_WORKSPACE=str(self.workspace), GITHUB_REPOSITORY="o/r",
                   GH_TOKEN=TOKEN, CFLITE_RETRY_DELAY="0", CFLITE_STEP_BUDGET=budget,
                   GITHUB_API_URL=f"http://127.0.0.1:{self.github.api.server_port}",
                   no_proxy="127.0.0.1")
        done = subprocess.run([sys.executable, str(SCRIPT), "--on-error", on_error], env=env,
                              capture_output=True, text=True, timeout=50)
        self.assertNotIn("Traceback", done.stderr)
        self.assertNotIn(TOKEN, done.stdout + done.stderr)
        return done.returncode, done.stdout

    def files(self, target):
        directory = self.corpora / target
        return {p.name: p.read_bytes() for p in directory.iterdir()} if directory.exists() else None

    def assert_no_leftovers(self):
        self.assertEqual([p.name for p in self.corpora.glob(".fetch-*")], [])

    def test_stored_corpora_are_placed_and_token_stays_with_github(self):
        for number, name in enumerate(("fuzz_a", "fuzz_b"), 1):
            self.target(name)
            self.github.add(name, number, corpus_zip(name, {"./x": name.encode()}))
        code, out = self.run_script("fail")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.files("fuzz_a"), {"x": b"fuzz_a"})
        self.assertEqual(self.files("fuzz_b"), {"x": b"fuzz_b"})
        self.assert_no_leftovers()
        self.assertNotIn("::", out)
        api = [r for r in self.github.requests if r[0] == "api"]
        self.assertEqual(api[0][1],
                         "/repos/o/r/actions/artifacts?name=cifuzz-corpus-fuzz_a&per_page=100")
        self.assertEqual({r[2] for r in api}, {f"Bearer {TOKEN}"})
        self.assertEqual({r[2] for r in self.github.requests if r[0] == "blob"}, {None})

    def test_a_new_target_is_one_request_and_not_an_error(self):
        for mode in ("seeds", "fail"):
            with self.subTest(mode):
                self.github.requests.clear()
                self.target("fuzz_new")
                code, out = self.run_script(mode)
                self.assertEqual(code, 0)
                self.assertIn("::notice title=cflite corpus::fuzz_new: no stored corpus", out)
                self.assertEqual(len(self.github.requests), 1)
                self.assertIsNone(self.files("fuzz_new"))

    def test_quota_refusal_stops_batch_but_not_a_pr(self):
        for name in ("fuzz_a", "fuzz_b"):
            self.target(name)
        self.github.add("fuzz_b", 2, corpus_zip("fuzz_b", {"x": b"1"}))
        self.github.status["/repos/o/r/actions/artifacts?name=cifuzz-corpus-fuzz_a"] = [403, 403]
        code, out = self.run_script("fail")
        self.assertEqual(code, 1)
        self.assertIn("::error title=cflite corpus::fuzz_a: could not fetch", out)
        self.assertEqual(len(self.github.requests), 1)  # no retry of a 403, no second target
        code, out = self.run_script("seeds")
        self.assertEqual(code, 0)
        self.assertIn("::warning title=cflite corpus::fuzz_a: could not fetch", out)
        self.assertIsNone(self.files("fuzz_a"))
        self.assertEqual(self.files("fuzz_b"), {"x": b"1"})

    def test_a_server_error_is_retried(self):
        self.target("fuzz_a")
        self.github.add("fuzz_a", 1, corpus_zip("fuzz_a", {"x": b"1"}))
        self.github.status["/repos"] = [502, 503]
        self.assertEqual(self.run_script("fail")[0], 0)
        self.assertEqual(self.files("fuzz_a"), {"x": b"1"})

    def test_a_cut_off_download_is_an_error(self):
        self.target("fuzz_a")
        whole = corpus_zip("fuzz_a", {"x": b"1"})
        self.github.add("fuzz_a", 1, corpus_zip("fuzz_a", {"x": b"old"}))
        self.github.add("fuzz_a", 2, (whole[:-10], len(whole)), created="2026-12-02T00:00:00Z")
        code, out = self.run_script("fail")
        self.assertEqual(code, 1, out)  # a network fault, so not a reason to use the older copy
        self.assertIn("(3 attempts)", out)
        self.assertIsNone(self.files("fuzz_a"))

    def test_an_unanswered_request_ends_with_the_budget(self):
        self.target("fuzz_a")
        self.target("fuzz_b")
        self.github.hang = True
        # The first request must outlive the 1s budget; the fake answers nothing at 3s.
        threading.Timer(3, self.github.release.set).start()
        code, out = self.run_script("seeds", budget="1")
        self.assertEqual(code, 0)
        self.assertIn("budget for all corpora is spent", out)
        self.assertEqual(len(self.github.requests), 1)

    def test_damaged_newest_falls_back_to_the_next(self):
        good = corpus_zip("fuzz_a", {"x": b"old"})
        # Wrong only in a file's content, well before the end: only the zip CRC shows it.
        corrupt = bytearray(corpus_zip("fuzz_a", {"x": b"MARK", "y": bytes(400_000)},
                                       compression=zipfile.ZIP_STORED, padding=400_000))
        corrupt[corrupt.index(b"MARK")] ^= 0xFF
        link = tarfile.TarInfo("link")
        link.type, link.linkname = tarfile.SYMTYPE, "x"  # stays inside, still refused
        bad = {"not a zip": b"junk", "corrupt": bytes(corrupt),
               "wrong name": corpus_zip("other", {"x": b"1"}),
               "empty": corpus_zip("fuzz_a", {}),
               "escapes": corpus_zip("fuzz_a", {"../../build-out/fuzz_a": b"evil"}),
               "link": corpus_zip("fuzz_a", {"x": b"1"}, link)}
        self.target("fuzz_a")
        for label, blob in bad.items():
            with self.subTest(label):
                self.github.artifacts.clear()
                self.github.add("fuzz_a", 1, good, created="2026-12-01T00:00:00Z")
                self.github.add("fuzz_a", 2, blob, created="2026-12-02T00:00:00Z")
                code, out = self.run_script("fail")
                self.assertEqual(code, 0, out)
                self.assertIn("artifact 2 is damaged", out)
                self.assertEqual(self.files("fuzz_a"), {"x": b"old"})
                self.assertIn(b"LLVMFuzzer", (self.out / "fuzz_a").read_bytes())
                self.assert_no_leftovers()
                (self.corpora / "fuzz_a" / "x").unlink()
                (self.corpora / "fuzz_a").rmdir()

    def test_only_damaged_copies_stop_batch(self):
        self.target("fuzz_a")
        for number in range(1, 6):
            self.github.add("fuzz_a", number, b"junk", created=f"2026-12-0{number}T00:00:00Z")
        code, out = self.run_script("fail")
        self.assertEqual(code, 1)
        self.assertEqual([r[1] for r in self.github.requests if r[0] == "blob"],
                         ["/5", "/4", "/3"])

    def test_other_branches_forks_and_expired_copies_are_ignored(self):
        self.target("fuzz_a")
        late = "2026-12-20T00:00:00Z"
        shadow = corpus_zip("fuzz_a", {"x": b"shadow"})
        self.github.add("fuzz_a", 1, corpus_zip("fuzz_a", {"x": b"good"}))
        self.github.add("fuzz_a", 2, shadow, created=late, run={"head_branch": "feature"})
        self.github.add("fuzz_a", 3, shadow, created=late, run={"head_repository_id": 9})
        self.github.add("fuzz_a", 4, shadow, created=late, expired=True)
        self.github.add("fuzz_a", 5, shadow, created=late, name="cifuzz-corpus-fuzz_ab")
        self.assertEqual(self.run_script("fail")[0], 0)
        self.assertEqual(self.files("fuzz_a"), {"x": b"good"})

    def test_an_unexpected_list_answer_is_an_error(self):
        self.target("fuzz_a")
        for body in (b"", b"<html>", b"[]", b"{}", b'{"artifacts": [{}]}', b'{"artifacts": 3}',
                     b'{"artifacts": [{"expired": false, "name": "cifuzz-corpus-fuzz_a",'
                     b' "workflow_run": "x"}]}'):
            with self.subTest(body):
                self.github.raw_list = body
                self.assertEqual(self.run_script("fail")[0], 1)
                code, out = self.run_script("seeds")
                self.assertEqual(code, 0)
                self.assertIn("::warning", out)

    def test_no_targets(self):
        self.target("llvm-symbolizer", b"\x7fELF")
        self.target("fuzz_a.options", b"LLVMFuzzerTestOneInput")
        self.target("fuzz_a_notes", b"LLVMFuzzerTestOneInput", mode=0o644)
        self.target("fuzz_\r\n::error::x")
        for missing in (False, True):
            if missing:
                self.out.rename(self.workspace / "elsewhere")
            with self.subTest(missing=missing):
                self.assertEqual(self.run_script("fail")[0], 1)
                code, out = self.run_script("seeds")
                self.assertEqual((code, out.count("\n")), (0, 1))
                self.assertIn("::warning", out)
        self.assertEqual(self.github.requests, [])


class Wiring(unittest.TestCase):
    def jobs(self):
        for name in ("cflite-pr.yml", "cflite-batch.yml"):
            for job, body in yaml.safe_load((WORKFLOWS / name).read_text())["jobs"].items():
                if any("run_fuzzers@" in s.get("uses", "") for s in body["steps"]):
                    yield job, body

    def test_every_fuzz_job_fetches_first_and_passes_no_token(self):
        expected = {"fuzz": "seeds", "batch": "fail", "coverage": "fail", "prune": "fail"}
        self.assertEqual({job for job, _ in self.jobs()}, set(expected))
        for job, body in self.jobs():
            with self.subTest(job):
                steps = body["steps"]
                at = {key: [i for i, s in enumerate(steps) if key in s.get("uses", "")
                            or key in s.get("run", "")]
                      for key in ("build_fuzzers@", "actions/checkout@",
                                  "cflite_fetch_corpora.py", "run_fuzzers@")}
                self.assertEqual([len(v) for v in at.values()], [1, 1, 1, 1])
                build, checkout, fetch, run = (v[0] for v in at.values())
                self.assertTrue(build < checkout < fetch < run)
                self.assertEqual(
                    steps[fetch]["run"].strip(),
                    "python3 cflite-tools/scripts/ci/cflite_fetch_corpora.py "
                    f"--on-error {expected[job]}")
                self.assertEqual(steps[fetch]["env"], {"GH_TOKEN": "${{ secrets.GITHUB_TOKEN }}"})
                for step in (steps[fetch], steps[run]):
                    self.assertNotIn("if", step)
                    self.assertNotIn("continue-on-error", step)
                self.assertEqual(steps[checkout]["with"]["path"], "cflite-tools")
                self.assertIs(steps[checkout]["with"]["persist-credentials"], False)
                self.assertEqual(steps[run]["with"]["github-token"], PLACEHOLDER)

    def test_no_coverage_artifact_means_keep_all(self):
        """Pruning on would make build_fuzzers page for an artifact that is not there."""
        steps = dict(self.jobs())["fuzz"]["steps"]
        script = next(s["run"] for s in steps if s.get("id") == "coverage_age")
        script = script.replace("${{ github.repository }}", "o/r")
        with tempfile.TemporaryDirectory(prefix="yuzu_test_cflite_") as temp:
            stub = pathlib.Path(temp, "gh")
            stub.write_text("#!/bin/sh\nexit 0\n")
            stub.chmod(0o755)
            output = pathlib.Path(temp, "output")
            env = dict(os.environ, PATH=f"{temp}:{os.environ['PATH']}",
                       GITHUB_OUTPUT=str(output), MAX_AGE_DAYS="30")
            subprocess.run(["bash", "-e", "-c", script], env=env, check=True, capture_output=True)
            self.assertEqual(output.read_text(), "force_keep_all=true\n")


if __name__ == "__main__":
    unittest.main()
