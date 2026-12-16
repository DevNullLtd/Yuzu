#!/usr/bin/env python3
"""Behavioural check of the Executions console's live-stream retry script (#7815).

The drawer twin is test_exec_drawer_behaviour.py. Here `fetchFragment` and the block from
`panelNote` to the cancel section of server/core/static/yuzu-operate.js are cut out and run under
node against a fake DOM, fake timers and clock, a fake EventSource and a fake fetch. It asserts:
a stream that was open and is then refused is retried with 1 s doubling to 60 s, jittered and at most
30 times, without touching the panel during an outage; a finished run or a 403 stops the retry; `stream-closed` stops for a
revoked credential and reattaches with backoff for `authority_changed`; a stopped watch opens
nothing.

Skips cleanly (exit 77) when `node` is not on PATH, unless YUZU_REQUIRE_NODE=1. Stdlib only.
"""
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

SRC = pathlib.Path(__file__).resolve().parents[1] / "server/core/static/yuzu-operate.js"
CUTS = (("function fetchFragment(url)", "// The copy for every non-200 answer"),
        ("function panelNote(text)", "// Cancel: the facts"))

DRIVER = r"""
const js = require('fs').readFileSync(0, 'utf8');
let timers = new Map(), nextTimer = 0, now = 1000000, delays = [];
globalThis.setTimeout = (f, ms) => { if (ms > 500) delays.push(ms); timers.set(++nextTimer, f); return nextTimer; };
globalThis.clearTimeout = id => { timers.delete(id); };
const runTimers = () => { const due = [...timers]; timers = new Map(); due.forEach(([, f]) => f()); };
Date.now = () => now;
Math.random = () => 0; // the retry jitter is off except where it is the thing under test
globalThis.window = { addEventListener() {} };
let sources = [];
globalThis.EventSource = class {
  constructor(url) { this.url = url; this.readyState = 0; this.L = {}; this.onerror = null; sources.push(this); }
  addEventListener(n, f) { (this.L[n] = this.L[n] || []).push(f); }
  close() { this.readyState = 2; this.closed = true; }
  emit(n, d) { if (!this.closed) (this.L[n] || []).forEach(f => f({ data: JSON.stringify(d || {}) })); }
  open() { this.readyState = 1; this.emit('open'); }
  fail(state) { if (!this.closed) { this.readyState = state; if (this.onerror) this.onerror(); } }
};
const el = () => ({ hidden: false, dataset: {}, kids: [], textContent: '',
  setAttribute() {}, getAttribute() { return null; }, appendChild(c) { this.kids.push(c); return c; },
  replaceChildren(...c) { this.kids = c; }, classList: { toggle() {} } });
globalThis.doc = { createElement: el };
globalThis.panel = el(); globalThis.devices = el(); globalThis.host = el();
globalThis.FETCH_TIMEOUT_MS = 10000;
globalThis.timeoutSignal = () => undefined;
globalThis.renderLocalTimes = () => {};
globalThis.writeQs = () => {};
let selected = null;
globalThis.$ = sel => sel === '[data-slot="selected"]' ? selected : null;
globalThis.$$ = () => [];
let answer, fetches = 0;
globalThis.fetch = () => { fetches++; return Promise.resolve(answer); };
// The names the cut shares with the rest of the controller.
globalThis.dseq = 0; globalThis.selectedId = '';
(0, eval)(js);
applySlots = html => { const s = /status="(\w+)"/.exec(html);
  selected = s ? { getAttribute: k => k === 'data-execution-status' ? s[1] : null } : null; };

const res = (status, body, redirected) => ({ status, redirected: !!redirected,
  text: () => Promise.resolve(body) });
const running = res(200, 'status="running"'), done = res(200, 'status="succeeded"');
const signIn = res(200, '<html>sign in</html>', true);
const fails = [];
const ok = (c, m) => { if (!c) fails.push(m); };
const flush = async () => { for (let i = 0; i < 4; i++) await new Promise(r => setImmediate(r)); };
const chip = () => liveChip.hidden ? '' : liveChip.kids.map(k => k.textContent).join('');
const note = () => panel.kids.map(k => k.textContent).join('|');
async function attempt(a) { answer = a; runTimers(); await flush(); }
async function watch() {
  stopLive(); timers = new Map(); sources = []; panel.kids = [];
  answer = running; showDetail('e1'); await flush();
  ok(sources.length === 1 && sources[0].url === '/sse/executions/e1', 'a running run is watched');
  sources[0].open(); delays = []; fetches = 0;
  return sources[0];
}
const last = () => sources[sources.length - 1];

(async () => {
  let es = await watch();
  es.fail(0); ok(!es.closed && chip() === 'Reconnecting…' && !delays.length, 'browser retry left alone');
  es.fail(2);
  ok(es.closed && delays.join() === '1000', 'refused after open: wait 1 s, got ' + delays);
  for (const a of [signIn, res(401, ''), res(503, ''), res(0, ''), signIn, signIn, signIn]) await attempt(a);
  ok(delays.join() === '1000,2000,4000,8000,16000,32000,60000,60000', 'backoff doubles to 60 s: ' + delays);
  ok(sources.length === 1 && note() === '' && chip() === 'Reconnecting…', 'outage leaves the panel: ' + note());
  await attempt(running);
  ok(sources.length === 2, 'a running run is reconnected');
  delays = []; last().fail(2);
  ok(delays.join() === '60000', 'a refused reconnect does not reset the backoff: ' + delays);
  await attempt(running); last().open(); delays = []; runTimers(); await flush(); last().fail(2);
  ok(delays.join() === '1000', 'a successful open resets the backoff: ' + delays);
  await attempt(done); const n = fetches; await attempt(running);
  ok(sources.length === 3 && fetches === n && !timers.size && chip() === '', 'a finished run stops');

  es = await watch(); es.fail(2); await attempt(res(403, ''));
  ok(note().includes('permission') && !timers.size && sources.length === 1, '403 is shown and stops');

  es = await watch(); es.fail(2); stopLive(); fetches = 0; await attempt(running);
  ok(!fetches && sources.length === 1, 'a stopped watch makes no attempt');

  es = await watch(); es.fail(2); answer = running; runTimers(); stopLive(); await flush();
  ok(sources.length === 1, 'an answer arriving after stop opens nothing');

  es = await watch(); answer = signIn;
  es.emit('stream-closed', { reason: 'credential_revoked' }); await flush(); runTimers(); await flush();
  ok(es.closed && sources.length === 1 && !timers.size, 'revoked: no reconnect');
  ok(note().includes('session has expired'), 'revoked: access-ended wording, got ' + note());

  es = await watch();
  for (let i = 0; i < 3; i++) {
    last().emit('stream-closed', { reason: 'authority_changed' });
    ok(last().closed && chip() === 'Reconnecting…', 'authority: closed, reconnecting');
    await attempt(running); last().open(); runTimers(); await flush();
    delays = delays.filter(d => d !== 3000); // the throttled re-read, not a retry wait
  }
  ok(sources.length === 4 && delays.join() === '1000,2000,4000', 'authority backoff: ' + delays);
  now += 60000; delays = [];
  last().emit('stream-closed', { reason: 'authority_changed' });
  ok(delays.join() === '1000', 'a stream that lasted a minute resets it: ' + delays);
  await attempt(res(404, ''));
  ok(sources.length === 4 && !timers.size && note().includes('not found'), 'not admitted: stop');

  es = await watch(); Math.random = () => 0.999; es.fail(2); Math.random = () => 0;
  ok(delays.join() === '751', 'jitter: ' + delays);

  es = await watch(); es.fail(2);
  for (let i = 0; i < 29; i++) await attempt(signIn);
  await attempt(running); last().open(); runTimers(); await flush(); delays = []; fetches = 0;
  last().fail(2);
  for (let i = 0; i < 40; i++) await attempt(signIn);
  delays = delays.filter(d => d !== 3000);
  ok(delays.length === 30 && fetches === 30, 'attempt cap: ' + delays.length + '/' + fetches);
  ok(!timers.size && chip() === 'Live updates unavailable.' && note() === '', 'capped: ' + chip());

  es = await watch();
  for (let i = 0; i < 12; i++) {
    last().emit('stream-closed', { reason: 'authority_changed' });
    await attempt(running); last().open(); runTimers(); await flush();
    delays = delays.filter(d => d !== 3000);
  }
  ok(delays.slice(-4).join() === '256000,300000,300000,300000', 'cycle cap: ' + delays);

  if (fails.length) { console.log(fails.join('\n')); process.exit(1); }
  console.log('operate console live retry behaviour ok');
})();
"""


def main() -> int:
    node = shutil.which("node")
    if node is None:
        if os.environ.get("YUZU_REQUIRE_NODE") == "1":
            print("YUZU_REQUIRE_NODE=1 but node is not on PATH")
            return 1
        print("SKIP: node not on PATH")
        return 77
    text = SRC.read_text(encoding="utf-8")
    js = ""
    for first, after in CUTS:
        a = text.index(first)
        js += text[a:text.index(after, a)]
    # A file, not `node -e`: a command line has a length limit on Windows (#6386).
    with tempfile.TemporaryDirectory(prefix="yuzu_test_operate_") as tmp:
        driver = pathlib.Path(tmp) / "driver.js"
        with open(driver, "w", encoding="utf-8", newline="\n") as f:
            f.write(DRIVER)
        r = subprocess.run([node, str(driver)], input=js, capture_output=True, encoding="utf-8",
                           timeout=30)
    sys.stdout.write(r.stdout + r.stderr)
    return r.returncode


if __name__ == "__main__":
    sys.exit(main())
