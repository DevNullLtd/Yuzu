#!/usr/bin/env python3
"""Behavioural check of the Hardware Actions tab's Run helper (hwRunAction).

test_hardware_ui.cpp pins the form markup; this runs the script that reads it. The function is cut
out of server/core/src/guardian_page_ui.cpp and executed under node against a fake form, then this
asserts what an operator would see: a number field holding text the browser cannot read and a blank
`data-required` field (dropdown, text or number) are each refused with a message before the confirm
prompt and send nothing, and good values are sent to /api/command with the blank optional one left
out.

Skips cleanly (exit 77) when `node` is not on PATH, unless YUZU_REQUIRE_NODE=1 is set, in which case
a missing node fails (exit 1); docs-lint.yml sets it. Stdlib only.
"""
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

SRC = pathlib.Path(__file__).resolve().parents[1] / "server/core/src/guardian_page_ui.cpp"
FIRST, AFTER = "    function hwRunAction(btn) {", "\n  </script>"

DRIVER = r"""
const js = require('fs').readFileSync(0, 'utf8');
let toasts, confirms, sent;
globalThis.window = { confirm: () => { confirms++; return true; }, alert: m => toasts.push(m), htmx: null };
globalThis.showToast = (m, level) => toasts.push(level + ':' + m);
globalThis.fetch = (url, o) => { sent.push({ url, body: JSON.parse(o.body) }); return new Promise(() => {}); };
(0, eval)(js);

const field = (name, value, opts = {}) => ({ name, value, validity: { badInput: !!opts.badInput },
  tag: opts.tag || 'input', hasAttribute: a => (opts.attrs || []).includes(a) });
// Honour the selector: a helper that stops selecting a field must stop seeing it here too.
const select = (fields, selector) => fields.filter(f => selector.split(',').some(s => {
  const m = s.match(/^(input|select)\[name\^="p_"\]$/);
  return !!m && m[1] === f.tag && f.name.startsWith('p_');
}));
const run = fields => {
  toasts = []; confirms = 0; sent = [];
  const attrs = { 'data-plugin': 'p', 'data-action': 'a', 'data-agent': 'agent-1', 'data-class': 'Read-only' };
  const form = { getAttribute: k => attrs[k] || null, querySelectorAll: sel => select(fields, sel),
    querySelector: s => s === '.hw-result' ? {} : null };
  hwRunAction({ closest: () => form, disabled: false });
};
const fails = [];
const ok = (c, m) => { if (!c) fails.push(m); };
const refused = (label, message) => {
  ok(toasts.length === 1 && toasts[0] === 'error:' + message, label + ': message, got ' + JSON.stringify(toasts));
  ok(confirms === 0, label + ': no confirm prompt');
  ok(sent.length === 0, label + ': nothing sent, got ' + JSON.stringify(sent));
};
const required = { attrs: ['data-required'] };
const dropdown = { attrs: ['data-required'], tag: 'select' };

// A number input the browser cannot read reports '' with validity.badInput set.
run([field('p_count', '', { badInput: true }), field('p_mode', 'x', dropdown)]);
refused('bad number', 'count is not a number');

run([field('p_count', '7'), field('p_mode', '', dropdown)]);
refused('blank required dropdown', 'A value is required for mode');

run([field('p_targets', '', required), field('p_opt', '')]);
refused('blank required text', 'A value is required for targets');

run([field('p_targets', 'host'), field('p_count', '', required)]);
refused('blank required number', 'A value is required for count');

run([field('p_count', '', { badInput: true, attrs: ['data-required'] })]);
refused('unreadable required number', 'count is not a number');

const integer = { attrs: ['data-integer'] };
for (const bad of ['1e1', '1.5', '1E3', '-', '.5']) {
  run([field('p_count', bad, integer)]);
  refused('integer box ' + bad, 'count must be a whole number');
}
run([field('p_count', '-3', integer), field('p_blank', '', integer), field('p_ratio', '1e1')]);
ok(confirms === 1 && sent.length === 1 &&
   JSON.stringify(sent[0].body.params) === JSON.stringify({ count: '-3', ratio: '1e1' }),
   'whole and non-integer numbers: sent as typed, got ' + JSON.stringify(sent));

run([field('p_count', '7'), field('p_mode', 'x', dropdown), field('p_opt', '')]);
ok(confirms === 1, 'good values: one confirm prompt');
ok(sent.length === 1 && sent[0].url === '/api/command', 'good values: one POST to /api/command');
ok(sent.length === 1 && JSON.stringify(sent[0].body) ===
   JSON.stringify({ plugin: 'p', action: 'a', agent_ids: ['agent-1'], params: { count: '7', mode: 'x' } }),
   'good values: body, got ' + JSON.stringify(sent));

if (fails.length) { console.log(fails.join('\n')); process.exit(1); }
console.log('hwRunAction behaviour ok');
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
    a = text.index(FIRST)
    js = text[a:text.index(AFTER, a)]
    if ')HTM"' in js:
        print("hwRunAction now spans two string literals: update the cut in this test")
        return 1
    # DRIVER goes to node as a file, not `node -e <source>`: a command line has a length limit
    # on Windows (#6386). The prefix keeps the name inside the Defender exclusion.
    with tempfile.TemporaryDirectory(prefix="yuzu_test_hwrun_") as tmp:
        driver = pathlib.Path(tmp) / "driver.js"
        with open(driver, "w", encoding="utf-8", newline="\n") as f:
            f.write(DRIVER)
        r = subprocess.run([node, str(driver)], input=js, capture_output=True, encoding="utf-8", timeout=30)
    sys.stdout.write(r.stdout + r.stderr)
    return r.returncode


if __name__ == "__main__":
    sys.exit(main())
