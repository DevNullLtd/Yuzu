#!/usr/bin/env python3
"""Behavioural check of the dashboard's re-read after `events-dropped` (#7815).

`clearResults` and the gap block of server/core/src/dashboard_ui.cpp are cut out and run under
node against a fake DOM, fake timers and clock and a recording htmx. It asserts that the results
page is re-read once output has been quiet for 2 s, is not put off for ever by further drops or by
a filter bar that is not there yet, is read every 15 s while output never pauses, and is not read
for a command this tab no longer watches, after Clear, or across a new Send.

Skips cleanly (exit 77) when `node` is not on PATH, unless YUZU_REQUIRE_NODE=1. Stdlib only.
"""
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

SRC = pathlib.Path(__file__).resolve().parents[1] / "server/core/src/dashboard_ui.cpp"
CUTS = (("function clearResults() {", "/* ── Scope management"),
        ("/* The server dropped frames meant for this tab", "/* Agent online/offline"))

DRIVER = r"""
const js = require('fs').readFileSync(0, 'utf8');
let now = 1000000, timers = new Map(), nextTimer = 0, reads = [], lists = 0;
globalThis.setTimeout = (f, ms) => { timers.set(++nextTimer, { f, due: now + ms }); return nextTimer; };
globalThis.clearTimeout = id => { timers.delete(id); };
Date.now = () => now;
function advance(ms) {
  const end = now + ms;
  for (;;) {
    let next = null;
    for (const [id, t] of timers) if (t.due <= end && (!next || t.due < next[1].due)) next = [id, t];
    if (!next) break;
    timers.delete(next[0]); now = next[1].due; next[1].f();
  }
  now = end;
}
const emitter = () => ({ L: {}, addEventListener(n, f) { (this.L[n] = this.L[n] || []).push(f); },
  emit(n, extra) { (this.L[n] || []).forEach(f => f(Object.assign({ target: this }, extra))); } });
const output = emitter(), dropped = emitter();
globalThis.instrForm = emitter();
let els = {};
const el = id => els[id] || (els[id] = { id, hidden: false, dataset: {}, tagName: 'DIV' });
globalThis.document = { body: {}, getElementById: el,
  querySelector: s => s === '[sse-swap="output"]' ? output
                    : s === '[sse-swap="events-dropped"]' ? dropped : null };
globalThis.htmx = { ajax: (m, url, opts) => reads.push({ url, opts, at: now }),
  trigger: () => { lists++; } };
globalThis.clearChartDeck = () => {};
globalThis.setBadge = () => {};
(0, eval)(js);

const fails = [];
const ok = (c, m) => { if (!c) fails.push(m); };
const drop = () => dropped.emit('htmx:sseMessage');
const row = () => output.emit('htmx:sseMessage');
// A tab whose Send is recent and whose filter bar has arrived.
function sent(armedMs) {
  instrForm.emit('htmx:beforeRequest'); instrForm.emit('htmx:afterRequest');
  advance(60000); reads = []; lists = 0; els = {};
  el('filter-bar').tagName = 'FORM'; el('live-gap').hidden = true;
  globalThis.rrBusy = 0;
  globalThis.rrArmedUntil = now + (armedMs === undefined ? 300000 : armedMs);
}

sent(); drop(); ok(!el('live-gap').hidden, 'the notice shows'); advance(5000);
ok(reads.length === 1 && lists === 1, 'quiet: one read, got ' + reads.length + '/' + lists);
ok(reads[0] && reads[0].opts.target === '#results-tbody' && reads[0].opts.source === el('filter-bar'),
   'the read replaces the rows');

sent(); for (let i = 0; i < 5; i++) { drop(); advance(20); }
advance(10000);
ok(reads.length === 1 && lists === 1, 'a burst is one read and one list refresh: ' + reads.length + '/' + lists);

// Requests made by elements inside the form bubble to it and are not a Send.
const child = { target: {} };
sent(); drop(); instrForm.emit('htmx:beforeRequest', child);
ok(!el('live-gap').hidden, 'a child request keeps the notice');
advance(5000); ok(reads.length === 1, 'and the pending read');

sent(-1); instrForm.emit('htmx:beforeSend', child); drop(); advance(5000);
ok(!timers.size, 'a child request is not a Send in flight');

sent(-1); instrForm.emit('htmx:beforeSend'); instrForm.emit('htmx:afterRequest', child);
drop(); advance(5000); ok(timers.size === 1, 'a child response does not end the Send');
instrForm.emit('htmx:afterRequest'); advance(5000);

sent(-1); drop(); advance(60000);
ok(!reads.length && !el('live-gap').hidden && !timers.size, 'old command: notice, no read');

sent(); el('filter-bar').tagName = 'DIV'; drop(); advance(4000);
ok(!reads.length, 'no filter bar yet: nothing to read');
el('filter-bar').tagName = 'FORM'; advance(1000);
ok(reads.length === 1, 'read once the filter bar is there, got ' + reads.length);

sent(); for (let i = 0; i < 12; i++) { drop(); advance(500); }
ok(reads.length >= 1, 'repeated drops do not put the read off');

sent(); drop(); for (let i = 0; i < 12; i++) { row(); advance(500); }
ok(!reads.length, 'no read while rows are still arriving, got ' + reads.length);
advance(5000);
ok(reads.length === 1, 'one read once quiet, got ' + reads.length);

sent(); const t0 = now; drop(); for (let i = 0; i < 40; i++) { row(); advance(500); }
ok(reads.length === 1 && reads[0].at - t0 >= 15000 && reads[0].at - t0 <= 17000,
   'output that never pauses is read at 15 s');
advance(5000);
ok(reads.length === 2 && !timers.size, 'and once more when it pauses, got ' + reads.length);

sent(); drop(); clearResults(); drop(); advance(10000);
ok(!reads.length, 'Clear: the table is not filled again');

sent(); drop(); instrForm.emit('htmx:beforeRequest');
ok(el('live-gap').hidden, 'a new Send hides the notice');
advance(10000); ok(!reads.length, 'a new Send cancels the pending read');

sent(-1); instrForm.emit('htmx:beforeRequest'); instrForm.emit('htmx:beforeSend');
drop(); advance(3000); ok(!reads.length && timers.size === 1, 'dropped during a Send: wait');
globalThis.rrArmedUntil = now + 300000; instrForm.emit('htmx:afterRequest'); advance(2000);
ok(reads.length === 1, 'read after that Send, got ' + reads.length);

sent(); globalThis.rrBusy = 1; drop(); advance(3000); ok(!reads.length, 'waits for a request in flight');
globalThis.rrBusy = 0; advance(1000); ok(reads.length === 1, 'then reads');

if (fails.length) { console.log(fails.join('\n')); process.exit(1); }
console.log('dashboard gap re-read behaviour ok');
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
        piece = text[a:text.index(after, a)]
        if ')HTM"' in piece:
            print("a cut spans two string literals: update this test")
            return 1
        js += piece
    # A file, not `node -e`: a command line has a length limit on Windows (#6386).
    with tempfile.TemporaryDirectory(prefix="yuzu_test_dashgap_") as tmp:
        driver = pathlib.Path(tmp) / "driver.js"
        with open(driver, "w", encoding="utf-8", newline="\n") as f:
            f.write(DRIVER)
        r = subprocess.run([node, str(driver)], input=js, capture_output=True, encoding="utf-8",
                           timeout=30)
    sys.stdout.write(r.stdout + r.stderr)
    return r.returncode


if __name__ == "__main__":
    sys.exit(main())
