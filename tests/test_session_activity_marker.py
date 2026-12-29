#!/usr/bin/env python3
"""A request the dashboard makes by itself must not extend an idle session.

With `--session-inactivity-secs` on, the shell's kActivityScript (app_shell.cpp) marks every
same-origin XHR and fetch that no recent operator input caused, and the event streams are marked
by path on the server (request_activity.hpp). `AuthRoutes::resolve_session` then reads the
session without sliding its idle window. This test pins two things:

* LEXICAL: nothing can make a request past that script. Every page carries the shell, nothing
  captures or replaces fetch or XHR ahead of it, no mechanism it does not wrap is used (beacon,
  worker, socket, meta refresh), every EventSource URL is a listed stream path, and no new call
  to `validate_session` can slide a session without being reviewed here.
* BEHAVIOUR: the script itself, run under node against fakes. Without node the lexical half
  still runs and can fail; if it passes the test reports skipped (77), unless YUZU_REQUIRE_NODE=1
  is set (docs-lint.yml sets it), in which case a missing node fails (exit 1).

A new timer poll needs nothing: it goes through XHR or fetch on a shell page. A failure here
means a change found another way, or a page without the shell. Stdlib only.
"""
import pathlib
import re
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from cpp_lex_helper import code_only, live_text  # noqa: E402

SRC = ROOT / "server/core/src"
STATIC = ROOT / "server/core/static"
OPEN, CLOSE = 'kActivityScript = R"JS(<script>', '</script>)JS"'
SHELL = "<!--yuzu:shell-->"

# The public landing and sign-in page: no chrome, and no request of its own (checked below).
NO_SHELL = {"home_ui.cpp"}
# Vendored or generated bundles: htmx, the SSE extension and ECharts, all on XHR/EventSource.
BUNDLES = {"static_js_bundle.cpp", "echarts.min.js", "cytoscape.min.js"}
# Every `validate_session(` in server sources. All but the first slide only on an operator's own
# POST or a sign-in; a new one must go through session_touch_for_request or be added here.
# auth_routes.cpp includes the `/logout` read that only names the cookie's account (kNone: the
# session is deleted next).
VALIDATE_SITES = {"auth.cpp": 1, "auth.hpp": 1, "auth_routes.cpp": 7, "settings_routes.cpp": 1}
# EventSource opened from a variable: (file, the line that gives the variable its value).
STREAM_VARS = {"instruction_ui.cpp": "var url = '/sse/executions/' + encodeURIComponent(execId);"}

failures: list[str] = []


def check(cond: bool, message: str) -> None:
    if not cond:
        failures.append(message)


def read(path: pathlib.Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def sources() -> dict[str, str]:
    """name -> text with comments removed, for everything a browser can be handed."""
    out = {}
    for f in [*SRC.rglob("*.cpp"), *SRC.rglob("*.hpp")]:
        if f.name not in BUNDLES:
            out[f.name] = live_text(read(f))
    for f in STATIC.glob("*.js"):
        if f.name not in BUNDLES:
            out[f.name] = read(f)
    return out


def check_server() -> None:
    routes = code_only(read(SRC / "auth_routes.cpp"))
    check(routes.count("const auto touch = session_touch_for_request(req);") == 1
          and routes.count("validate_session(token, touch, &unreadable,") == 1,
          "resolve_session must read the session with session_touch_for_request(req)")
    found = {}
    files = [*SRC.rglob("*.cpp"), *SRC.rglob("*.hpp"),
             *(ROOT / "server/core/include").rglob("*.hpp")]
    for f in files:
        n = len(re.findall(r"(?<![A-Za-z0-9_])validate_session\(", code_only(read(f))))
        if n:
            found[f.name] = n
    check(found == VALIDATE_SITES,
          f"validate_session call sites changed: {found} (expected {VALIDATE_SITES}); a call "
          "that serves a request must pass session_touch_for_request(req)")


def check_pages(texts: dict[str, str]) -> None:
    pages = 0
    for name, text in texts.items():
        if name.endswith(".js") or not re.search(r"<!doctype|<html[\s>]", text, re.I):
            continue
        if name in NO_SHELL:
            for tok in ("setInterval", "setTimeout", "fetch(", "hx-trigger", "EventSource"):
                check(tok not in text, f"{name} has no shell, so it must not use {tok}")
            continue
        pages += 1
        start = re.search(r"<!doctype|<html[\s>]", text, re.I).start()
        shell = text.find(SHELL, start)
        check(shell >= 0, f"{name}: a page without the app shell marker sends unmarked polls")
        head = text[start:shell]
        for tok in ("fetch(", "XMLHttpRequest", "htmx.ajax", "EventSource", "setInterval"):
            check(tok not in head, f"{name}: {tok} ahead of the shell runs before the script")
        for tag, script in re.findall(r'(<script[^>]*src="/static/(yuzu-[a-z0-9-]+\.js)"[^>]*>)',
                                      head):
            if " defer" in tag or not (STATIC / script).exists():
                continue
            body = read(STATIC / script)
            check("window.fetch" not in body and "XMLHttpRequest" not in body,
                  f"{name}: {script} takes fetch or XHR before the shell script wraps them")
    check(pages >= 25, f"only {pages} shell pages found: the scan is not seeing the pages")


def check_bypasses(texts: dict[str, str]) -> None:
    banned = ("sendBeacon", "new Worker", "SharedWorker", "serviceWorker", "new WebSocket",
              'http-equiv="refresh"')
    wraps = ("window.fetch =", "window.fetch=", "XMLHttpRequest.prototype")
    for name, text in texts.items():
        for tok in banned:
            check(tok not in text, f"{name}: {tok} makes requests the shell script cannot mark")
        if name != "app_shell.cpp":
            for tok in wraps:
                check(tok not in text, f"{name}: replaces fetch or XHR; app_shell.cpp owns that")


def check_streams(texts: dict[str, str]) -> None:
    header = read(SRC / "request_activity.hpp")
    exact = set(re.findall(r'path == "([^"]+)"', header))
    prefixes = tuple(re.findall(r'path\.starts_with\("([^"]+)"\)', header))
    check(bool(exact) and bool(prefixes), "request_activity.hpp stream table not found")

    def listed(url: str) -> bool:
        path = url.split("?", 1)[0]
        return path in exact or path.startswith(prefixes)

    seen = 0
    for name, text in texts.items():
        for url in re.findall(r"""sse-connect\\?['"]?\s*[,=]\s*\\?['"]([^'"\\]+)""", text):
            seen += 1
            check(listed(url), f"{name}: stream {url} is not in is_event_stream_path")
        for arg in re.findall(r"new EventSource\(([^;]*)", text):
            seen += 1
            literal = re.match(r"""\s*['"]([^'"]+)['"]""", arg)
            if literal:
                check(listed(literal.group(1)),
                      f"{name}: stream {literal.group(1)} is not in is_event_stream_path")
                continue
            pinned = STREAM_VARS.get(name)
            check(pinned is not None and pinned in text,
                  f"{name}: EventSource({arg.strip()[:40]} opens a URL this test cannot read")
    check(seen >= 5, f"only {seen} event streams found: the scan is not seeing them")


def script_text() -> str:
    text = read(SRC / "app_shell.cpp")
    begin = text.index(OPEN) + len(OPEN)
    return text[begin:text.index(CLOSE, begin)]


def check_script_wiring() -> None:
    shell = code_only(read(SRC / "app_shell.cpp"))
    at = shell.find("out += kActivityScript;")
    check(at >= 0, "render_shell does not emit kActivityScript")
    for later in ("out += kShellScript;", "out += kBellScript;"):
        check(shell.find(later) > at, f"kActivityScript must come before {later}")
    name = re.search(r'kAutomaticRequestHeader\[\] = "([^"]+)"', read(SRC / "request_activity.hpp"))
    check(bool(name) and f"HEADER='{name.group(1)}'" in script_text(),
          "the script and request_activity.hpp spell the header differently")


DRIVER = r"""
const js = require('fs').readFileSync(0, 'utf8');
const L = {}; let now = 100000, assigned = [];
globalThis.performance = { now: () => now };
globalThis.location = { href: 'https://y.example/', origin: 'https://y.example',
                        assign: u => assigned.push(u) };
let answer = { status: 200, redirect: null };
class XHR {
  constructor() { this.headers = {}; this.L = []; }
  open() {}
  setRequestHeader(k, v) { this.headers[k] = v; }
  addEventListener(t, f) { this.L.push(f); }
  getResponseHeader() { return answer.redirect; }
  send() { this.status = answer.status; this.L.forEach(f => f()); }
}
globalThis.XMLHttpRequest = XHR;
const sent = [];
const window_ = { addEventListener: (t, f) => (L[t] = L[t] || []).push(f),
  confirm: m => m === 'yes', prompt: m => m === 'yes' ? 'typed' : null,
  fetch: (input, init) => { sent.push({ input, init }); return Promise.resolve({ status: answer.status }); } };
globalThis.window = window_;
(0, eval)(js);
const fails = []; const ok = (c, m) => { if (!c) fails.push(m); };
const fire = (t, trusted, detail) => (L[t] || []).forEach(f => f({ type: t, isTrusted: trusted, detail }));
const xhr = (url = '/fragments/x', method = 'GET') => { const x = new XHR(); x.open(method, url); x.send(); return 'X-Yuzu-Automatic' in x.headers; };
const fetched = async (url = '/api/x', init) => { await window_.fetch(url, init); const i = sent[sent.length - 1].init;
  return !!(i && i.headers && new Headers(i.headers).has('X-Yuzu-Automatic')); };
(async () => {
  ok(xhr(), 'XHR with no input is marked');
  ok(await fetched(), 'fetch with no input is marked');
  for (const t of ['pointerdown', 'keydown', 'click', 'input', 'change', 'wheel', 'touchstart']) {
    now += 60000; fire(t, false); ok(xhr(), 'script-raised ' + t + ' is not input');
    fire(t, true); ok(!xhr(), 'operator ' + t + ' counts for XHR'); ok(!(await fetched()), 'operator ' + t + ' counts for fetch');
  }
  for (const t of ['scroll', 'submit', 'pointermove']) {
    now += 60000; fire(t, true); ok(xhr(), t + ' is not an input event');
  }
  now += 60000; fire('click', true);
  now += 4999; ok(!xhr(), 'inside the window');
  now += 2; ok(xhr(), 'past the window');
  ok(!window_.confirm('no') && xhr(), 'a refused confirm is not input');
  ok(window_.confirm('yes') && !xhr(), 'an accepted confirm is input');
  now += 60000; ok(window_.prompt('no') === null && xhr(), 'a cancelled prompt is not input');
  ok(window_.prompt('yes') === 'typed' && !xhr(), 'an answered prompt is input');
  now += 60000;
  ok(!xhr('https://other.example/x'), 'cross-origin XHR untouched');
  ok(!(await fetched('https://other.example/x')), 'cross-origin fetch untouched');
  ok(!(await fetched('/api/health', { credentials: 'omit' })), 'a fetch without credentials is untouched');
  const own = { credentials: 'same-origin', headers: { Accept: 'text/html' } };
  ok(await fetched('/api/x', own), 'fetch with init is marked');
  ok(new Headers(sent[sent.length - 1].init.headers).get('Accept') === 'text/html', 'caller headers kept');
  ok(!('X-Yuzu-Automatic' in own.headers), 'caller init not modified');
  await window_.fetch(new Request('https://y.example/api/x', { headers: { Accept: 'a/b' } }));
  ok(new Headers(sent[sent.length - 1].init.headers).get('Accept') === 'a/b', 'Request headers kept');
  // A marked GET answered 401 goes to sign-in once; nothing else does.
  answer = { status: 401, redirect: null };
  xhr('/fragments/x', 'POST'); await fetched('/api/x', { method: 'POST' });
  answer = { status: 401, redirect: '/home' }; xhr();
  // An unreadable session is a 503: the page stays, so does what was typed into it.
  answer = { status: 503, redirect: null }; xhr(); await fetched(); fire('htmx:sseError');
  await new Promise(r => setImmediate(r));
  answer = { status: 401, redirect: null }; fire('click', true); xhr(); await fetched();
  ok(assigned.length === 0, 'POST, HX-Redirect and operator requests are left to their caller');
  // A refused htmx event stream asks /api/me, which is what ends the page.
  now += 60000; const before = sent.length; fire('htmx:sseError');
  await new Promise(r => setImmediate(r));
  ok(sent.length === before + 1 && sent[before].input === '/api/me', 'stream error asks /api/me');
  ok(assigned.length === 1, 'and goes to sign-in');
  // A stream the server ended with its own sse-close frame asks too; a close the page
  // caused (a swapped or removed element) does not; an operator's recent input defers it.
  now += 60000; let n = sent.length; fire('htmx:sseClose', false, { type: 'nodeReplaced' });
  fire('htmx:sseClose', false, { type: 'nodeMissing' }); fire('htmx:sseClose', false);
  await new Promise(r => setImmediate(r));
  ok(sent.length === n, 'a page-caused stream close asks nothing');
  fire('click', true); fire('htmx:sseClose', false, { type: 'message' });
  await new Promise(r => setImmediate(r));
  ok(sent.length === n, 'a server stream close right after operator input asks nothing');
  now += 60000; fire('htmx:sseClose', false, { type: 'message' });
  await new Promise(r => setImmediate(r));
  ok(sent.length === n + 1 && sent[n].input === '/api/me', 'a server-ended stream asks /api/me');
  await fetched(); xhr(); await fetched();
  ok(assigned.length === 1 && assigned[0] === '/login', 'one trip to sign-in, got ' + assigned);
  if (fails.length) { console.error(fails.join('\n')); process.exit(1); }
})();
"""


def check_behaviour() -> bool:
    """False when node is absent."""
    node = shutil.which("node")
    if not node:
        return False
    with tempfile.TemporaryDirectory(prefix="yuzu_test_activity_") as tmp:
        driver = pathlib.Path(tmp) / "driver.js"
        driver.write_text(DRIVER, encoding="utf-8")
        run = subprocess.run([node, str(driver)], input=script_text(), capture_output=True,
                             text=True, encoding="utf-8", timeout=30)
    check(run.returncode == 0, "script behaviour:\n" + run.stdout + run.stderr)
    return True


def main() -> int:
    texts = sources()
    check_server()
    check_pages(texts)
    check_bypasses(texts)
    check_streams(texts)
    check_script_wiring()
    ran_node = check_behaviour()
    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1
    if not ran_node:
        if os.environ.get("YUZU_REQUIRE_NODE") == "1":
            # docs-lint.yml runs this on a hosted image that ships node: a missing node there
            # must fail, not skip the behaviour half of the check.
            print("YUZU_REQUIRE_NODE=1 but node is not on PATH", file=sys.stderr)
            return 1
        print("node not found: lexical checks passed, script behaviour not run")
        return 77  # meson reports a skip
    return 0


if __name__ == "__main__":
    sys.exit(main())
