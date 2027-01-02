// Run from tests/puppeteer after installing its dependencies. The loopback server sends
// the same HTMX events as the product without requiring a fleet or a privileged account.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import puppeteer from 'puppeteer';

const asset = name => readFileSync(new URL('../../server/core/' + name, import.meta.url), 'utf8');
const echoOutput = name => readFileSync(
  new URL('../unit/server/golden/echo-live-header/' + name + '.html', import.meta.url), 'utf8').trimEnd();
const bundle = asset('src/static_js_bundle.cpp');
const htmx = [...bundle.matchAll(/R"HTMXEOF\(([\s\S]*?)\)HTMXEOF"/g)].map(m => m[1]).join('');
const sse = bundle.match(/R"SSEEOF\(([\s\S]*?)\)SSEEOF"/)[1];
const scripts = new Map([['/htmx.js', htmx], ['/sse.js', sse],
                         ['/dashboard.js', asset('static/yuzu-operate-extras.js')]]);
const streams = new Set();
const key = 'a'.repeat(64);
let loseReceipt = false;
function emit(event, data) {
  for (const res of streams) res.write('event: ' + event + '\ndata: ' + data + '\n\n');
}
const server = createServer((req, res) => {
  if (req.url === '/events') {
    res.writeHead(200, { 'Content-Type': 'text/event-stream' });
    res.write(': ready\n\n');
    streams.add(res);
    res.on('close', () => streams.delete(res));
  } else if (req.url === '/api/dashboard/echo-execute') {
    emit('echo-partial', key); // first endpoint finished before the submitter received the POST
    if (loseReceipt) res.writeHead(504);
    else res.writeHead(200, { 'X-Yuzu-Coverage-Key': key });
    res.end();
  } else if (scripts.has(req.url)) {
    res.writeHead(200, { 'Content-Type': 'text/javascript' });
    res.end(scripts.get(req.url));
  } else {
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end(`<!doctype html><body data-page="dashboard" hx-ext="sse" sse-connect="/events">
      <span id="echo-coverage"></span><span id="echo-live-coverage"></span><span id="status-badge"></span>
      <div sse-swap="output" hx-swap="none"></div><div sse-swap="command-status" hx-swap="none"></div>
      <div sse-swap="echo-partial" hx-swap="none"></div><table><thead id="results-thead"><tr><th>Agent</th><th>Previous label</th></tr></thead><tbody id="results-tbody"></tbody></table>
      <button id="send" hx-post="/api/dashboard/echo-execute" hx-swap="none">Run</button>
      <script>document.addEventListener("htmx:sseOpen", () => window.streamReady = true)</script>
      <script src="/htmx.js"></script><script src="/sse.js"></script><script src="/dashboard.js"></script>`);
  }
});
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
const browser = await puppeteer.launch({ headless: true });
try {
  const url = 'http://127.0.0.1:' + server.address().port;
  const [submitter, observer] = await Promise.all([browser.newPage(), browser.newPage()]);
  await Promise.all([submitter.goto(url), observer.goto(url)]);
  // A background tab may not get animation frames. Poll the event flags and DOM
  // on a timer, and bring the submitting tab forward before the first click.
  for (const page of [submitter, observer])
    await page.waitForFunction(() => window.streamReady === true, {polling: 50});
  assert.equal(streams.size, 2);
  await submitter.bringToFront();
  await submitter.click('#send');
  await submitter.waitForFunction(() => document.querySelector('#echo-coverage').textContent.includes('partial'));
  emit('command-status', '<span id="status-badge" hx-swap-oob="outerHTML">DONE</span>'); // second endpoint
  for (const page of [submitter, observer]) {
    await page.waitForFunction(() => document.querySelector('#status-badge').textContent === 'DONE', {polling: 50});
    assert.match(await page.$eval('#echo-live-coverage', el => el.textContent), /partial/);
  }
  assert.equal(await observer.$eval('#echo-coverage', el => el.textContent), '');
  // A command-record lookup failed for the first frame, so there is no trusted
  // schema event. The native response-provenance test pins the emitted fragments.
  emit('output', echoOutput('header'));

  emit('output', '<tbody id="results-tbody" hx-swap-oob="innerHTML"><tr data-live-table-reset="true"><td>Waiting</td></tr></tbody>');
  for (const page of [submitter, observer])
    await page.waitForFunction(() => document.querySelector('#echo-live-coverage').textContent === '', {polling: 50});
  assert.match(await submitter.$eval('#echo-coverage', el => el.textContent), /partial/);
  emit('output', echoOutput('row'));
  for (const page of [submitter, observer]) {
    await page.waitForFunction(() => document.querySelector('#results-tbody').textContent.includes('late_value'), {polling: 50});
    assert.deepEqual(await page.$$eval('#results-thead th', cells => cells.map(c => c.textContent)),
                     ['Agent', 'Waiting for schema...']);
  }
  loseReceipt = true;
  await submitter.click('#send');
  await submitter.waitForFunction(() => document.querySelector('#echo-coverage').textContent.includes('could not be verified'));
  console.log('PASS: submitting and observing tabs retained partial coverage across a clean terminal and reset with the live table.');
} finally {
  await browser.close();
  for (const res of streams) res.end();
  server.close();
}
