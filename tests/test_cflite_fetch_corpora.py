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
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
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
        root = tarfile.TarInfo("./")  # upstream's make_archive always writes this entry
        root.type, root.mode = tarfile.DIRTYPE, 0o755
        tar.addfile(root)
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
        self.extra_count = 0  # records total_count promises but no page holds
        self.delete_after_list = []  # indexes removed once a page was served
        self.hang = False
        self.arrived = threading.Event()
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
                fake.arrived.set()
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
                query = urllib.parse.parse_qs(url.query)
                every = fake.artifacts.get(query["name"][0].removeprefix("cifuzz-corpus-"), [])
                size, page = int(query["per_page"][0]), int(query["page"][0])
                found = every[(page - 1) * size:page * size]
                self.reply(200, fake.raw_list if fake.raw_list is not None
                           else json.dumps({"total_count": len(every) + fake.extra_count,
                                            "artifacts": found}).encode())
                if fake.delete_after_list:
                    del every[fake.delete_after_list.pop()]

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
        env["GITHUB_RUN_ID"] = "77"
        mode = ["--verify-uploads"] if on_error == "verify" else ["--on-error", on_error]
        done = subprocess.run([sys.executable, str(SCRIPT), *mode], env=env,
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
                         "/repos/o/r/actions/artifacts?name=cifuzz-corpus-fuzz_a&per_page=100&page=1")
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


        def drop_the_connection_after_the_budget():
            self.github.arrived.wait(30)
            time.sleep(1.5)
            self.github.release.set()

        threading.Thread(target=drop_the_connection_after_the_budget, daemon=True).start()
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
                self.assertIn("artifact 2 is ", out)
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
        self.assertIn("delete damaged artifacts 5, 4, 3", out)

    def test_only_empty_copies_count_as_no_corpus(self):
        self.target("fuzz_a")
        for number in range(1, 6):  # more than MAX_DAMAGED
            self.github.add("fuzz_a", number, corpus_zip("fuzz_a", {}))
        code, out = self.run_script("fail")
        self.assertEqual(code, 0, out)
        self.assertIn("no stored corpus", out)
        self.github.add("fuzz_a", 3, b"junk")
        self.assertEqual(self.run_script("fail")[0], 1)

    def test_an_encrypted_archive_is_unusable_not_a_crash(self):
        self.target("fuzz_a")
        blob = bytearray(corpus_zip("fuzz_a", {"x": b"1"}))
        blob[6] |= 1                               # local header flag
        blob[blob.index(b"PK\x01\x02") + 8] |= 1  # central directory flag
        self.github.add("fuzz_a", 1, bytes(blob))
        self.assertEqual(self.run_script("seeds")[0], 0)
        self.assertEqual(self.run_script("fail")[0], 1)

    def test_an_impossible_timestamp_is_damage_not_a_crash(self):
        self.target("fuzz_a")
        odd = tarfile.TarInfo("odd")
        odd.mtime = 2 ** 70
        self.github.add("fuzz_a", 1, corpus_zip("fuzz_a", {"x": b"old"}))
        self.github.add("fuzz_a", 2, corpus_zip("fuzz_a", {"x": b"new"}, odd),
                        created="2026-12-02T00:00:00Z")
        code, out = self.run_script("fail")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.files("fuzz_a"), {"x": b"old"})

    def test_a_corpus_beyond_the_first_page_is_found(self):
        self.target("fuzz_a")
        for number in range(1, 151):
            self.github.add("fuzz_a", number, b"", run={"head_repository_id": 9})
        code, out = self.run_script("fail")  # all 150 seen, none ours: truly a new target
        self.assertEqual(code, 0, out)
        self.assertIn("no stored corpus", out)
        self.github.add("fuzz_a", 500, corpus_zip("fuzz_a", {"x": b"good"}))
        self.assertEqual(self.run_script("fail")[0], 0)
        self.assertEqual(self.files("fuzz_a"), {"x": b"good"})

    def test_an_empty_copy_does_not_hide_a_good_one(self):
        self.target("fuzz_a")
        late = "2026-12-20T00:00:00Z"
        self.github.add("fuzz_a", 1, corpus_zip("fuzz_a", {}), created=late)
        for number in range(2, 101):
            self.github.add("fuzz_a", number, b"", created=late, run={"head_repository_id": 9})
        self.github.add("fuzz_a", 500, corpus_zip("fuzz_a", {"x": b"good"}))  # on page 2
        self.assertEqual(self.run_script("fail")[0], 0)
        self.assertEqual(self.files("fuzz_a"), {"x": b"good"})

    def test_a_deletion_between_pages_cannot_hide_a_corpus(self):
        self.target("fuzz_a")
        for number in range(1, 151):
            self.github.add("fuzz_a", number, b"", run={"head_repository_id": 9})
        self.github.artifacts["fuzz_a"][100]["workflow_run"]["head_repository_id"] = 1
        self.github.delete_after_list = [0]  # the good one slips from page 2 to page 1
        code, out = self.run_script("fail")
        self.assertEqual(code, 1, out)
        self.assertIn("changed while reading", out)

    def test_an_unknown_origin_is_not_used_and_not_ruled_out(self):
        self.target("fuzz_a")
        good = corpus_zip("fuzz_a", {"x": b"1"})
        for run in ({"repository_id": None}, {"head_branch": None}, None):
            with self.subTest(run):
                self.github.artifacts.clear()
                self.github.add("fuzz_a", 1, good, run=run or {})
                if run is None:
                    self.github.artifacts["fuzz_a"][0]["workflow_run"] = None
                self.assertEqual(self.run_script("fail")[0], 1)
                self.assertIsNone(self.files("fuzz_a"))

    def test_none_needs_a_complete_and_consistent_list(self):
        self.target("fuzz_a")
        self.github.add("fuzz_a", 1, corpus_zip("fuzz_a", {}))
        for difference in (4, -1):  # promises more than it shows, then fewer
            with self.subTest(difference):
                self.github.extra_count = difference
                code, out = self.run_script("fail")
                self.assertEqual(code, 1, out)
                self.assertIn("list was incomplete", out)

    def test_an_incomplete_list_is_not_a_new_target(self):
        self.target("fuzz_a")
        self.github.extra_count = 1
        code, out = self.run_script("fail")
        self.assertEqual(code, 1)
        self.assertIn("list was incomplete", out)
        self.assertEqual(len(self.github.requests), 1)  # an empty page ends the search
        for number in range(1, 700):  # more than MAX_PAGES holds, none usable
            self.github.add("fuzz_a", number, b"", run={"head_branch": "feature"})
        self.github.extra_count = 0
        self.github.requests.clear()
        self.assertEqual(self.run_script("fail")[0], 1)
        self.assertEqual(len(self.github.requests), 5)

    def test_other_branches_forks_and_expired_copies_are_ignored(self):
        self.target("fuzz_a")
        late = "2026-12-20T00:00:00Z"
        shadow = corpus_zip("fuzz_a", {"x": b"shadow"})
        self.github.add("fuzz_a", 1, corpus_zip("fuzz_a", {"x": b"good"}))
        self.github.add("fuzz_a", 2, shadow, created=late, run={"head_branch": "feature"})
        self.github.add("fuzz_a", 3, shadow, created=late, run={"head_repository_id": 9})
        self.github.add("fuzz_a", 6, shadow, created=late,
                        run={"repository_id": None, "head_repository_id": None})
        self.github.add("fuzz_a", 4, shadow, created=late, expired=True)
        self.github.add("fuzz_a", 5, shadow, created=late, name="cifuzz-corpus-fuzz_ab")
        self.assertEqual(self.run_script("fail")[0], 0)
        self.assertEqual(self.files("fuzz_a"), {"x": b"good"})

    def two_records_one_undated(self):
        for number, created in ((1, None), (2, "2026-12-01T00:00:00Z")):
            self.github.add("fuzz_a", number, b"", created=created)
        return json.dumps({"total_count": 2, "artifacts": self.github.artifacts["fuzz_a"]}).encode()

    def test_an_unexpected_list_answer_is_an_error(self):
        self.target("fuzz_a")
        for body in (b"", b"<html>", b"[]", b"{}", b'{"total_count": 0}',
                     b'{"total_count": 1, "artifacts": [{}]}', b'{"total_count": 1, "artifacts": 3}',
                     b'{"total_count": 1, "artifacts": [{"expired": false, "name": "cifuzz-corpus-fuzz_a",'
                     b' "id": 1, "workflow_run": "x"}]}',
                     self.two_records_one_undated()):
            with self.subTest(body):
                self.github.raw_list = body
                self.assertEqual(self.run_script("fail")[0], 1)
                code, out = self.run_script("seeds")
                self.assertEqual(code, 0)
                self.assertIn("::warning", out)

    def test_verify_passes_when_this_run_uploaded_every_corpus(self):
        for number, name in enumerate(("fuzz_a", "fuzz_b"), 1):
            self.target(name)
            self.github.add(name, number, b"", created="2026-12-02T00:00:00Z",
                            size_in_bytes=900, run={"id": 77})
            self.github.add(name, number + 10, b"", size_in_bytes=1000, run={"id": 5})
        code, out = self.run_script("verify")
        self.assertEqual(code, 0, out)
        self.assertNotIn("::", out)
        self.assertEqual(len(self.github.requests), 2)  # one named lookup per target

    def test_verify_fails_when_a_target_has_no_upload_from_this_run(self):
        self.target("fuzz_a")
        self.target("fuzz_b")
        self.github.add("fuzz_a", 1, b"", size_in_bytes=900, run={"id": 77})
        self.github.add("fuzz_b", 2, b"", size_in_bytes=900, run={"id": 5})
        self.github.add("fuzz_b", 3, b"", size_in_bytes=900, run={"id": 77}, expired=True)
        code, out = self.run_script("verify")
        self.assertEqual(code, 1)
        self.assertIn("::error title=cflite corpus::fuzz_b: this run uploaded no corpus", out)
        self.assertNotIn("fuzz_a: this run", out)

    def test_verify_warns_on_a_corpus_under_half_the_copy_before_it(self):
        self.target("fuzz_a")
        self.github.add("fuzz_a", 1, b"", created="2026-12-02T00:00:00Z",
                        size_in_bytes=400, run={"id": 77})
        self.github.add("fuzz_a", 2, b"", size_in_bytes=1000, run={"id": 5})
        code, out = self.run_script("verify")
        self.assertEqual(code, 0, out)
        self.assertIn("::warning title=cflite corpus::fuzz_a: the uploaded corpus is 400 bytes", out)

    def test_verify_fails_when_github_refuses_the_lookup(self):
        self.target("fuzz_a")
        self.github.status["/repos"] = [403]
        code, out = self.run_script("verify")
        self.assertEqual(code, 1)
        self.assertIn("::error title=cflite corpus::could not check the uploaded corpora", out)

    def test_no_targets(self):
        self.target("llvm-symbolizer", b"\x7fELF")
        self.target("fuzz_a.options", b"LLVMFuzzerTestOneInput")
        self.target("fuzz_a_notes", b"LLVMFuzzerTestOneInput", mode=0o644)
        self.target("fuzz_\r\n::error::x")
        self.target("fuzz_zero_bytes", b"")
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
        for path in sorted(WORKFLOWS.glob("*.yml")):
            if "run_fuzzers@" not in path.read_text():
                continue
            for job, body in yaml.safe_load(path.read_text())["jobs"].items():
                if any("run_fuzzers@" in s.get("uses", "") for s in body["steps"]):
                    yield job, body

    def test_every_fuzz_job_fetches_first_and_passes_no_token(self):
        expected = {"fuzz": "seeds", "batch": "fail", "coverage": "fail", "prune": "fail"}
        self.assertEqual({job for job, _ in self.jobs()}, set(expected))
        for job, body in self.jobs():
            with self.subTest(job):
                self.assertNotIn("continue-on-error", body)
                self.assertEqual(body["permissions"]["actions"], "read")
                self.assertEqual(body["permissions"]["contents"], "read")
                steps = body["steps"]
                at = {key: [i for i, s in enumerate(steps) if key in s.get("uses", "")
                            or key in s.get("run", "")]
                      for key in ("build_fuzzers@", "actions/checkout@",
                                  "cflite_fetch_corpora.py --on-error", "run_fuzzers@",
                                  "cflite_fetch_corpora.py --verify-uploads")}
                self.assertEqual([len(v) for v in at.values()],
                                 [1, 1, 1, 1, 1 if job == "batch" else 0])
                build, checkout, fetch, run = (v[0] for v in list(at.values())[:4])
                self.assertTrue(build < checkout < fetch < run)
                if job == "batch":  # the upload check follows the run, unconditionally
                    verify = steps[at["cflite_fetch_corpora.py --verify-uploads"][0]]
                    self.assertTrue(run < steps.index(verify))
                    self.assertEqual(verify["env"], {"GH_TOKEN": "${{ secrets.GITHUB_TOKEN }}"})
                    self.assertNotIn("if", verify)
                    self.assertNotIn("continue-on-error", verify)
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

    def test_a_script_change_runs_both_workflows(self):
        for name in ("cflite-pr.yml", "cflite-batch.yml"):
            on = yaml.safe_load((WORKFLOWS / name).read_text())[True]  # YAML 1.1 reads `on` so
            paths = (on.get("pull_request") or on.get("push"))["paths"]
            self.assertIn("scripts/ci/cflite_fetch_corpora.py", paths, name)

    @unittest.skipUnless(shutil.which("jq"), "needs jq")
    def test_no_live_coverage_artifact_means_keep_all(self):
        """Pruning on would make build_fuzzers page for an artifact that is not there."""
        steps = dict(self.jobs())["fuzz"]["steps"]
        script = next(s["run"] for s in steps if s.get("id") == "coverage_age")
        script = script.replace("${{ github.repository }}", "o/r")
        script = script.replace("date -u -d \"$created_at\" +%s", "date -u +%s")  # GNU only
        now = "2026-12-20T00:00:00Z"
        for records, expected in (
                ([], "true"),
                ([{"expired": True, "created_at": now}], "true"),
                ([{"expired": True, "created_at": now}, {"expired": False}], "true"),
                ([{"expired": False, "created_at": now}], "false")):
            with self.subTest(records), \
                    tempfile.TemporaryDirectory(prefix="yuzu_test_cflite_") as temp:
                pathlib.Path(temp, "answer").write_text(json.dumps({"artifacts": records}))
                stub = pathlib.Path(temp, "gh")
                stub.write_text('#!/bin/sh\n# gh api URL --jq FILTER\n'
                                f'exec jq -c "$4" "{temp}/answer"\n')
                stub.chmod(0o755)
                output = pathlib.Path(temp, "output")
                env = dict(os.environ, PATH=f"{temp}:{os.environ['PATH']}",
                           GITHUB_OUTPUT=str(output), MAX_AGE_DAYS="30")
                subprocess.run(["bash", "-e", "-c", script], env=env, check=True,
                               capture_output=True)
                self.assertEqual(output.read_text(), f"force_keep_all={expected}\n")


if __name__ == "__main__":
    unittest.main()
