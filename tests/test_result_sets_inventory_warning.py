#!/usr/bin/env python3
"""Behavioural check of the Result sets page's inventory-query outcome (yuzu-operate-extras.js).

The real file is loaded under node against a minimal fake DOM and a fake YuzuDialog. The
"From inventory" button is clicked, the dialog answers, and the request answers with a create
response. Asserted: when the response names devices left out of the read
(excluded_agent_count > 0) the page shows a warning with the count and the ids, as text only;
it says the set is partial, and what that blocks, only when the response says `partial`; and it
shows nothing extra when neither holds.

Skips (77) when `node` is not on PATH. Stdlib only.
"""
import os
import pathlib
import shutil
import subprocess
import sys

JS = pathlib.Path(__file__).resolve().parents[1] / "server/core/static/yuzu-operate-extras.js"

DRIVER = r"""
const src = require('fs').readFileSync(process.env.YUZU_OX_JS, 'utf8');
const node = tag => ({ tag, className: '', textContent: '', children: [], dataset: {}, listeners: {},
  get firstChild() { return this.children[0] || null; },
  appendChild(c) { this.children.push(c); return c; },
  removeChild(c) { this.children.splice(this.children.indexOf(c), 1); return c; },
  addEventListener(t, f) { this.listeners[t] = f; },
  set innerHTML(v) { throw new Error('markup sink used'); } });
const ids = { 'ox-rs-out': node('div'), 'ox-rs-inv': node('button') };
const body = node('body');
body.dataset.page = 'result-sets';
let answer = null;
const posted = [];
globalThis.document = { body, readyState: 'complete', addEventListener() {},
  getElementById: i => ids[i] || null, querySelector: () => null, createElement: node };
globalThis.navigator = {};
globalThis.window = { YuzuDialog: {
  form: () => Promise.resolve({ plugin: 'p', field: 'f', op: 'exists', value: '', parent: '', name: '' }),
  request: (method, url) => {
    if (method !== 'POST') return Promise.resolve({ ok: true, status: 200, data: { data: { result_sets: [] } } });
    posted.push(url);
    return Promise.resolve({ ok: true, status: 201, data: { data: answer } });
  } }, addEventListener() {}, htmx: null };
(0, eval)(src);

const fails = [];
const ok = (c, m) => { if (!c) fails.push(m); };
const run = async created => {
  answer = created;
  ids['ox-rs-inv'].listeners.click();
  for (let i = 0; i < 20; ++i) await new Promise(r => setImmediate(r));
  return ids['ox-rs-out'].children.map(c => ({ cls: c.className, text: c.textContent }));
};

(async () => {
  let notes = await run({ excluded_agents: [], excluded_agent_count: 0, partial: false });
  ok(posted[0] === '/api/v1/result-sets/from-inventory-query', 'precondition: the inventory route was called');
  ok(notes.length === 1 && notes[0].cls === 'ox-note ok', 'count 0: only the success note, got ' + JSON.stringify(notes));
  notes = await run({});
  ok(notes.length === 1, 'fields absent: only the success note, got ' + JSON.stringify(notes));
  notes = await run({ excluded_agents: ['<img src=x>', 'agent-b'], excluded_agent_count: 2, partial: true });
  ok(notes.length === 2 && notes[0].cls === 'ox-note ok' && notes[1].cls === 'ox-note warn',
     'two left out: success then warning, got ' + JSON.stringify(notes));
  if (notes[1]) {
    ok(notes[1].text.startsWith('2 devices were left out'), 'count is stated: ' + notes[1].text);
    ok(notes[1].text.includes(': <img src=x>, agent-b.'), 'ids are listed as text: ' + notes[1].text);
    ok(notes[1].text.includes('marked partial'), 'says the set is partial: ' + notes[1].text);
    ok(notes[1].text.includes('NOT, LEN or STARTSWITH on it will not run'), 'says what partial means: ' + notes[1].text);
  }
  // Left out, but outside the parent scope: the response says the set is not partial.
  notes = await run({ excluded_agents: ['agent-a'], excluded_agent_count: 1, partial: false });
  ok(notes[1] && notes[1].text.startsWith('1 device was left out'), 'singular: ' + JSON.stringify(notes));
  ok(notes[1] && !notes[1].text.includes('partial'), 'not partial: must not say so: ' + JSON.stringify(notes));
  // Partial from the parent alone, with nothing left out of this read.
  notes = await run({ excluded_agents: [], excluded_agent_count: 0, partial: true });
  ok(notes.length === 2 && notes[1].text.startsWith('The set is marked partial'),
     'inherited partial is still said: ' + JSON.stringify(notes));
  notes = await run({ excluded_agents: ['agent-a'], excluded_agent_count: 103, partial: true });
  ok(notes.length === 2 && notes[1].text.includes(': agent-a and 102 more.'),
     'a cut list says how many more: ' + JSON.stringify(notes));
  for (const f of fails) console.error('FAIL ' + f);
  process.exit(fails.length ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
"""


def main() -> int:
    node = shutil.which("node")
    if not node:
        print("SKIP: node not found")
        return 77
    env = dict(os.environ, YUZU_OX_JS=str(JS))
    proc = subprocess.run([node, "-e", DRIVER], env=env, capture_output=True, text=True, timeout=50)
    sys.stdout.write(proc.stdout)
    sys.stderr.write(proc.stderr)
    if proc.returncode == 0:
        print("PASS: result sets inventory warning behaviour")
    return proc.returncode


if __name__ == "__main__":
    sys.exit(main())
