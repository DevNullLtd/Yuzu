#!/usr/bin/env python3
"""scripts/mint-reenrolment-tokens.py against a local stand-in for the batch route."""
import contextlib
import http.server
import importlib.util
import io
import json
import os
import pathlib
import stat
import tempfile
import threading
import unittest

SRC = pathlib.Path(__file__).resolve().parent.parent / "scripts" / "mint-reenrolment-tokens.py"
spec = importlib.util.spec_from_file_location("mint", SRC)
mint = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mint)


class Route(http.server.BaseHTTPRequestHandler):
    calls, fail_after, redirect = [], None, None

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        Route.calls.append((self.path, self.headers["Authorization"], body))
        n, code = body["count"], 200
        if Route.redirect:
            self.send_response(307)
            self.send_header("Location", Route.redirect)
            self.end_headers()
            return
        if Route.fail_after is not None:
            n, code = Route.fail_after, 503
        out = json.dumps({"count": n, "tokens": [f"tok-{len(Route.calls)}-{i}" for i in range(n)]}).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *a):
        pass


class MintTest(unittest.TestCase):
    def setUp(self):
        Route.calls, Route.fail_after, Route.redirect = [], None, None
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Route)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        self.dir = tempfile.TemporaryDirectory(prefix="yuzu_test_")
        self.ids = os.path.join(self.dir.name, "ids")
        self.out = os.path.join(self.dir.name, "out")
        os.environ["YUZU_TOKEN"] = "admin-secret"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.dir.cleanup()
        os.environ.pop("YUZU_TOKEN", None)

    def run_it(self, ids, *more, url=None):
        with open(self.ids, "w") as f:
            f.write("\n".join(ids) + "\n")
        text = io.StringIO()
        with contextlib.redirect_stdout(text), contextlib.redirect_stderr(text):
            rc = mint.main(["--url", url or self.url, "--ids", self.ids, "--out", self.out, *more])
        return rc, text.getvalue()

    def rows(self):
        with open(self.out) as f:
            return [line.rstrip("\n").split("\t") for line in f]

    def test_one_single_use_token_per_distinct_id(self):
        rc, text = self.run_it(["a", "b", "", "a"])
        self.assertEqual((rc, self.rows()), (0, [["a", "tok-1-0"], ["b", "tok-1-1"]]))
        path, auth, body = Route.calls[0]
        self.assertEqual((path, auth), ("/api/settings/enrollment-tokens/batch", "Bearer admin-secret"))
        self.assertEqual((body["count"], body["max_uses"], body["ttl_hours"]), (2, 1, 24))
        self.assertEqual(stat.S_IMODE(os.stat(self.out).st_mode), 0o600)
        self.assertNotIn("tok-", text)
        self.assertNotIn("admin-secret", text)

    def test_batches(self):
        rc, _ = self.run_it([f"id-{i}" for i in range(mint.BATCH + 1)])
        self.assertEqual((rc, [c[2]["count"] for c in Route.calls]), (0, [mint.BATCH, 1]))
        self.assertEqual(len({t for _, t in self.rows()}), mint.BATCH + 1)

    def test_a_partial_failure_keeps_the_minted_tokens(self):
        Route.fail_after = 1
        rc, text = self.run_it(["a", "b"])
        self.assertEqual((rc, self.rows()), (1, [["a", "tok-1-0"]]))
        self.assertIn("1 of 2", text)

    def test_never_overwrites(self):
        with open(self.out, "w") as f:
            f.write("older")
        with self.assertRaises(FileExistsError):
            self.run_it(["a"])
        self.assertEqual(Route.calls, [])

    def test_refuses_before_any_request(self):
        for ids, more, url in ((["a b"], (), None), ([""], (), None), (["a"], ("--ttl-hours", "0"), None),
                               (["a"], (), "http://yuzu.example"),
                               (["a"], (), "http://evil@localhost"), (["a"], (), "https://"),
                               (["a"], (), self.url + "/x")):
            with self.assertRaises(SystemExit):
                self.run_it(ids, *more, url=url)
        self.assertEqual(Route.calls, [])

    def test_http_proxy_never_sees_the_token(self):
        seen = []

        class Proxy(Route):
            def do_POST(self):
                seen.append(self.path)
                self.send_error(502)

        proxy = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        names = ("http_proxy", "HTTP_PROXY", "no_proxy", "NO_PROXY")
        old = {k: os.environ.pop(k, None) for k in names}
        os.environ["http_proxy"] = f"http://127.0.0.1:{proxy.server_address[1]}"
        try:
            rc, _ = self.run_it(["a"])
        finally:
            for k, v in old.items():
                os.environ.pop(k, None)
                if v is not None:
                    os.environ[k] = v
            proxy.shutdown()
            proxy.server_close()
        self.assertEqual((rc, seen, len(Route.calls)), (0, [], 1))

    def test_a_bad_admin_token_is_never_shown(self):
        os.environ["YUZU_TOKEN"] = "admin-secret\r\n"  # from a CRLF file: usable once trimmed
        self.assertEqual(self.run_it(["a"])[0], 0)
        self.assertEqual(Route.calls[0][1], "Bearer admin-secret")
        for bad in ("SENTINEL\rx", "SENTINEL x", "SENTINEL\u00e9", " "):
            os.environ["YUZU_TOKEN"] = bad
            with self.assertRaises(SystemExit) as c:
                self.run_it(["a"])
            self.assertNotIn("SENTINEL", str(c.exception))
        self.assertEqual(len(Route.calls), 1)

    def test_a_redirect_is_not_followed(self):
        Route.redirect = self.url + "/elsewhere"
        rc, _ = self.run_it(["a"])
        self.assertEqual((rc, len(Route.calls)), (1, 1))


if __name__ == "__main__":
    unittest.main()
