#!/usr/bin/env python3
"""Behavioural check of the Instructions executions-drawer live-update script (#3844).

test_instruction_extras_ui.cpp pins the script's text; this runs it. The functions from
`execCssEsc` to `toggleExecDetail` are cut out of server/core/src/instruction_ui.cpp and
executed under node against a fake DOM, fake timers, a fake EventSource and a recording
htmx, then asserts what an operator would see: one final re-read after the run completes
(also with a refresh already pending), one after a first connect is refused, a backed-off retry
after a stream that was open is refused (#7815), none while the browser is reconnecting, a stop on
`stream-closed` for a revoked credential, a backed-off reattach for `authority_changed`, and
nothing once the drawer is closed. The re-read is
issued from the run's row so that htmx orders it after the row's first-load request.

The row's own keydown handler (the attribute in server/core/src/workflow_routes.cpp) is run the
same way: Enter and Space open the drawer once, a held key (`repeat`) does not toggle it again.

Skips cleanly (exit 77) when `node` is not on PATH, unless YUZU_REQUIRE_NODE=1 is set, in
which case a missing node fails (exit 1); docs-lint.yml sets it. Stdlib only.
"""
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

SRC = pathlib.Path(__file__).resolve().parents[1] / "server/core/src/instruction_ui.cpp"
ROUTES = pathlib.Path(__file__).resolve().parents[1] / "server/core/src/workflow_routes.cpp"
FIRST = "function execCssEsc("
AFTER = "/* Tear down all sources on browser navigation away"

DRIVER = r"""
const js = require('fs').readFileSync(0, 'utf8');
let timers = new Map(), nextTimer = 0, sources = [], reads = [];
let delays = [], fetches = [], answer;
Math.random = () => 0; // the retry jitter is off except where it is the thing under test
globalThis.setTimeout = (f, ms) => { if (ms > 500) delays.push(ms); timers.set(++nextTimer, f); return nextTimer; };
globalThis.clearTimeout = id => { timers.delete(id); };
const runTimers = () => { const due = [...timers]; timers = new Map(); due.forEach(([, f]) => f()); };
globalThis.window = globalThis;
globalThis.CSS = { escape: s => String(s) };
globalThis.htmx = { ajax: (method, url, opts) => reads.push({ method, url, opts }) };
globalThis.EventSource = class {
  constructor(url) { this.url = url; this.readyState = 1; this.L = {}; this.onerror = null; sources.push(this); }
  addEventListener(n, f) { (this.L[n] = this.L[n] || []).push(f); }
  close() { this.readyState = 2; this.closed = true; }
  emit(n, d) { if (!this.closed) (this.L[n] || []).forEach(f => f({ data: JSON.stringify(d || {}) })); }
  fail(state) { if (!this.closed) { this.readyState = state; if (this.onerror) this.onerror(); } }
};
const classes = (...c) => { const s = new Set(c); return {
  add: x => s.add(x), remove: x => s.delete(x), contains: x => s.has(x),
  toggle: x => { if (s.has(x)) s.delete(x); else s.add(x); } }; };
let content, detail, row, notes;
globalThis.document = { querySelectorAll: () => [] };
globalThis.execEventSources = new Map();
globalThis.execWatches = new Map();
(0, eval)(js);

const fails = [];
const ok = (c, m) => { if (!c) fails.push(m); };
function open() {
  timers = new Map(); sources = []; reads = [];
  execEventSources.clear(); execDrawerRefreshTimers.clear();
  notes = [];
  content = { name: 'content', insertAdjacentHTML: (where, html) => notes.push({ where, html,
    remove() { notes.splice(notes.indexOf(this), 1); } }) };
  detail = { classList: classes('exec-detail'), querySelectorAll: () => [],
    querySelector: s => s === '.exec-live-off' ? notes[0] || null : content };
  row = { classList: classes('exec-row'), nextElementSibling: detail,
    getAttribute: k => ({ 'data-execution-id': 'e1', 'data-execution-status': 'running' })[k] };
  detail.previousElementSibling = row;
  toggleExecDetail(row);
  runTimers(); // the deferred start of live updates
  ok(sources.length === 1 && sources[0].url === '/sse/executions/e1', 'opening starts one stream');
  return sources[0];
}
function expect(n, what) {
  runTimers(); runTimers();
  ok(reads.length === n, what + ': expected ' + n + ' read(s), got ' + reads.length);
  if (n && reads.length) {
    ok(reads[0].method === 'GET' && reads[0].url === '/fragments/executions/e1/detail', what + ': url');
    ok(reads[0].opts.target === content && reads[0].opts.swap === 'innerHTML', what + ': target');
    // Issued from the row, so htmx queues it behind the row's own first-load request.
    ok(reads[0].opts.source === row, what + ': source is the row');
  }
}
let es = open(); es.emit('execution-completed'); ok(es.closed, 'completion closes the stream');
expect(1, 'run completes');
es = open(); es.emit('agent-transition', { agent_id: 'a', status: 'success' }); es.emit('execution-completed');
expect(1, 'completion with a refresh already pending');
es = open(); es.emit('execution-completed'); toggleExecDetail(row);
expect(0, 'drawer closed before the final read');
es = open(); es.fail(2); ok(es.closed && execEventSources.size === 0, 'a refused stream is dropped');
expect(1, 'stream refused');
es = open(); es.emit('agent-transition', { agent_id: 'a', status: 'success' }); es.fail(2);
expect(1, 'refused reconnect with a refresh pending');
es = open(); es.fail(2); toggleExecDetail(row);
expect(0, 'drawer closed after a refused stream');
es = open(); es.fail(0); ok(!es.closed && execEventSources.size === 1, 'reconnecting keeps the stream');
expect(0, 'browser reconnecting');
es = open(); toggleExecDetail(row); ok(es.closed, 'closing the drawer closes the stream');
expect(0, 'drawer closed while running');

// #7815: a stream that was open and is then refused is retried, probing the run first.
globalThis.fetch = url => { fetches.push(url); return Promise.resolve(answer); };
const fragment = st => '<div data-slot="selected" data-execution-id="e1" data-execution-status="' + st + '">';
const page = st => ({ ok: true, redirected: false, status: 200, text: () => Promise.resolve(fragment(st)) });
const signIn = { ok: true, redirected: true, status: 200, text: () => Promise.resolve('<html>sign in</html>') };
const refused = code => ({ ok: false, redirected: false, status: code, text: () => Promise.resolve('') });
const flush = () => new Promise(r => setImmediate(r));
async function attempt(a) { answer = a; runTimers(); await flush(); await flush(); }
function openThenRefused() {
  const s = open(); if (s.onopen) s.onopen(); delays = []; fetches = []; s.fail(2); return s;
}
(async () => {
  es = openThenRefused();
  ok(es.closed && reads.length === 0 && delays.join() === '1000', 'refused after open: wait 1 s');
  for (const a of [signIn, refused(401), refused(503), signIn, signIn, signIn, signIn]) await attempt(a);
  ok(delays.join() === '1000,2000,4000,8000,16000,32000,60000,60000', 'backoff doubles to 60 s: ' + delays);
  ok(sources.length === 1 && reads.length === 0, 'no new stream and no htmx read while refused');
  ok(fetches[0] === '/fragments/executions/e1/detail?view=page', 'probe url');
  await attempt(page('running'));
  ok(sources.length === 2 && sources[1].url === '/sse/executions/e1', 'a running run is reconnected');
  delays = []; sources[1].fail(2);
  ok(delays.join() === '60000', 'a refused reconnect does not reset the backoff: ' + delays);
  await attempt(page('running'));
  sources[2].onopen(); runTimers();
  ok(reads.length === 1, 'a stream resumed by a retry re-reads the run once');
  reads = []; delays = []; sources[2].fail(2);
  ok(delays.join() === '1000', 'a successful open resets the backoff: ' + delays);
  await attempt(page('succeeded'));
  ok(sources.length === 3 && !execEventSources.size && !execWatches.size, 'a finished run stops');
  expect(1, 'finished run read once');

  es = openThenRefused(); await attempt(refused(404));
  ok(sources.length === 1 && !execWatches.size && delays.length === 1, '404 stops the retry');

  es = openThenRefused(); toggleExecDetail(row); await attempt(page('running'));
  ok(fetches.length === 0 && sources.length === 1, 'closing the drawer cancels the retry');

  es = openThenRefused(); answer = page('running'); runTimers(); toggleExecDetail(row);
  await flush(); await flush();
  ok(sources.length === 1, 'a probe answered after the drawer closed opens nothing');

  es = open(); if (es.onopen) es.onopen(); delays = []; es.emit('stream-closed', { reason: 'credential_revoked' });
  ok(es.closed && !execEventSources.size && !execWatches.size && !delays.length, 'stream-closed stops');
  ok(!notes.length, 'no line on stream-closed');
  expect(1, 'stream-closed read once');

  // authority_changed: probe, reattach while admitted, doubling while it keeps closing.
  es = open(); if (es.onopen) es.onopen(); delays = []; fetches = [];
  let cur = es;
  for (let i = 0; i < 3; i++) {
    cur.emit('stream-closed', { reason: 'authority_changed' });
    ok(cur.closed, 'the closed stream is dropped');
    await attempt(page('running'));
    cur = sources[sources.length - 1];
    if (cur.onopen) cur.onopen();
  }
  ok(sources.length === 4 && delays.join() === '1000,2000,4000', 'reattach backs off: ' + delays);
  cur.emit('stream-closed', { reason: 'authority_changed' }); await attempt(refused(403));
  ok(sources.length === 4 && !execWatches.size && !execEventSources.size, 'no longer admitted: stop');

  // A wait is shortened by up to a quarter, so tabs do not come back together.
  Math.random = () => 0.999; openThenRefused(); Math.random = () => 0;
  ok(delays.join() === '751', 'jitter: ' + delays);

  // 30 tries without a successful open end the watch; an open starts the count again.
  es = openThenRefused();
  for (let i = 0; i < 29; i++) await attempt(signIn);
  await attempt(page('running')); sources[1].onopen(); runTimers(); delays = []; fetches = [];
  sources[1].fail(2);
  for (let i = 0; i < 40; i++) await attempt(signIn);
  ok(delays.length === 30 && fetches.length === 30, 'attempt cap: ' + delays.length + '/' + fetches.length);
  ok(!execWatches.size && !timers.size, 'the capped watch is gone');
  ok(notes.length === 1 && notes[0].where === 'beforebegin' &&
     notes[0].html.includes('>Live updates unavailable.<'), 'giving up says so once');
  execStartLiveUpdates(detail, 'e1');
  ok(!notes.length, 'a new watch removes the line');

  // Streams that keep being closed for authority wait up to 5 minutes.
  es = open(); if (es.onopen) es.onopen(); delays = []; cur = es;
  for (let i = 0; i < 12; i++) {
    cur.emit('stream-closed', { reason: 'authority_changed' });
    await attempt(page('running'));
    cur = sources[sources.length - 1];
    if (cur.onopen) cur.onopen();
  }
  ok(delays.slice(-4).join() === '256000,300000,300000,300000', 'cycle cap: ' + delays);

  if (fails.length) { console.log(fails.join('\n')); process.exit(1); }
  console.log('executions drawer behaviour ok');
})();
"""

# The handler body, run as the browser would (`this` = the row, `event` = the key event).
KEY_DRIVER = r"""
const body = require('fs').readFileSync(0, 'utf8');
const handler = new Function('event', body);
const fails = [];
function press(key, repeat) {
  const row = { clicks: 0, click() { this.clicks++; } };
  const ev = { key, repeat, prevented: 0, preventDefault() { this.prevented++; } };
  handler.call(row, ev);
  return { clicks: row.clicks, prevented: ev.prevented };
}
const check = (what, got, clicks, prevented) => {
  if (got.clicks !== clicks || got.prevented !== prevented)
    fails.push(what + ': expected ' + clicks + ' click(s) and ' + prevented + ' preventDefault, got '
               + got.clicks + ' and ' + got.prevented);
};
check('Enter', press('Enter', false), 1, 1);
check('Space', press(' ', false), 1, 1);
check('held Enter', press('Enter', true), 0, 1);
check('held Space', press(' ', true), 0, 1); // still stops the page scrolling
check('Tab', press('Tab', false), 0, 0);
if (fails.length) { console.log(fails.join('\n')); process.exit(1); }
console.log('executions row key handler ok');
"""


def row_key_handler() -> str:
    """The JavaScript in the row's `onkeydown="..."` attribute, from the C++ string literals."""
    text = ROUTES.read_text(encoding="utf-8")
    a = text.index('onkeydown=\\"')
    z = text.index('\\" "', a)
    region = text[a + len('onkeydown=\\"'):z]
    # Adjacent C++ literals ("..." newline "...") are one string.
    return re.sub(r'"\s*\n\s*"', "", region)


def main() -> int:
    node = shutil.which("node")
    if node is None:
        if os.environ.get("YUZU_REQUIRE_NODE") == "1":
            # docs-lint.yml runs this on a hosted image that ships node: a missing node
            # there must fail, not skip the only check that runs this script.
            print("YUZU_REQUIRE_NODE=1 but node is not on PATH")
            return 1
        print("SKIP: node not on PATH")
        return 77
    text = SRC.read_text(encoding="utf-8")
    a = text.index(FIRST)
    js = text[a:text.index(AFTER, a)]
    if ')HTM"' in js:
        print("the drawer script now spans two string literals: update the cut in this test")
        return 1
    # DRIVER goes to node as a file, not `node -e <source>`: a command line has a length limit
    # on Windows (#6386). The prefix keeps the name inside the Defender exclusion.
    with tempfile.TemporaryDirectory(prefix="yuzu_test_drawer_") as tmp:
        driver = pathlib.Path(tmp) / "driver.js"
        with open(driver, "w", encoding="utf-8", newline="\n") as f:
            f.write(DRIVER)
        r = subprocess.run([node, str(driver)], input=js, capture_output=True, encoding="utf-8",
                           timeout=30)
        sys.stdout.write(r.stdout + r.stderr)
        if r.returncode:
            return r.returncode
        keys = pathlib.Path(tmp) / "keys.js"
        with open(keys, "w", encoding="utf-8", newline="\n") as f:
            f.write(KEY_DRIVER)
        r = subprocess.run([node, str(keys)], input=row_key_handler(), capture_output=True,
                           encoding="utf-8", timeout=30)
    sys.stdout.write(r.stdout + r.stderr)
    return r.returncode


if __name__ == "__main__":
    sys.exit(main())
