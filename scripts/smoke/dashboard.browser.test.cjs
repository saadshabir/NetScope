// Requires Chrome and Node 20+. From the repository root:
// npm install --prefix tmp/dashboard-tests --no-save playwright-core
// NODE_PATH=./tmp/dashboard-tests/node_modules node --test scripts/smoke/dashboard*.test.cjs
const assert = require('node:assert/strict');
const { before, after, test } = require('node:test');
const path = require('node:path');
const { chromium } = require('playwright-core');

let browser;
before(async () => { browser = await chromium.launch({ channel: 'chrome' }); });
after(async () => { await browser?.close(); });

async function dashboard(t) {
  const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
  t.after(() => page.close());
  await page.route('http://dashboard.test/**', route => {
    const file = new URL(route.request().url()).pathname;
    return route.fulfill({ path: path.join(__dirname, '../../web/static', file === '/' ? 'index.html' : file) });
  });
  await page.addInitScript(() => {
    // Deliver synthetic WebSocket messages and advance the render clock explicitly.
    window.WebSocket = class {
      static OPEN = 1;
      readyState = 1;
      send(data) { window.requested = JSON.parse(data).id; }
    };
    let time = 0;
    window.paint = () => renderFrame(time += 2000);
    window.receive = msg => ws.onmessage({ data: JSON.stringify(msg) });
    window.hello = rate => {
      connect();
      ws.onopen();
      receive({ type: 'hello', version: 'test', sample_rate: rate });
      paint();
    };
    window.samples = (first, count) => {
      for (let id = first; id < first + count; id++) {
        receive({ type: 'packet_sample', id, ts: id, protocol: 'TCP' });
        if ((id - first + 1) % 24 === 0) paint();
      }
      paint();
    };
  });
  await page.goto('http://dashboard.test/');
  await page.evaluate(() => hello(1));
  return page;
}

test('reconnect replaces packet rows, selection and rate together, including while paused', async t => {
  const page = await dashboard(t);
  const view = () => page.evaluate(() => [
    document.querySelector('#sampleRate').textContent,
    Array.from(ui.packetsBody.rows, row => row.dataset.id),
    selectedPacketId,
    ui.detailContent.style.display,
  ]);
  await page.evaluate(() => {
    samples(1, 2);
    ui.packetsBody.rows[0].click();
    receive({ type: 'packet_detail', id: 2, layers: [{ name: 'old', fields: [] }] });
    togglePause();
  });
  const frozen = await view();
  assert.deepEqual(frozen, ['(1 in 1)', ['2', '1'], 2, '']);
  await page.evaluate(() => {
    hello(2);
    samples(2, 1);
    window.requested = null;
    ui.packetsBody.rows[0].click();
  });
  assert.equal(await page.evaluate(() => window.requested), null);
  assert.deepEqual(await view(), frozen);
  await page.evaluate(() => { togglePause(); paint(); });
  assert.deepEqual(await view(), ['(1 in 2)', ['2'], null, 'none']);
  await page.evaluate(() => hello(0));
  assert.deepEqual(await view(), ['(disabled)', [], null, 'none']);
  assert.equal(await page.locator('#packetsEmpty').innerText(), 'Packet sampling is disabled');
  assert.ok(await page.locator('#packetsEmpty').isVisible());
});

test('a new capture at the same rate can reuse IDs without retaining old rows', async t => {
  const page = await dashboard(t);
  await page.evaluate(() => {
    samples(1, 3);
    ui.packetsBody.rows[0].focus();
    hello(1);
    samples(1, 1);
  });
  assert.deepEqual(await page.locator('#packetsBody tr').evaluateAll(rows => rows.map(r => r.dataset.id)), ['1']);
  await page.keyboard.press('ArrowDown');
  await assertFocusedRow(page, 1);
});

test('packet IDs track only retained rows across eviction, reuse and reconnect', async t => {
  const page = await dashboard(t);
  const view = () => page.evaluate(() => ({
    rows: Array.from(ui.packetsBody.rows, row => Number(row.dataset.id)),
    ids: Array.from(recentPacketIds),
  }));
  const arrivals = Array.from({ length: 1200 }, (_, i) => (i ^ 1) + 1);
  await page.evaluate(ids => {
    for (const [index, id] of ids.entries()) {
      receive({ type: 'packet_sample', id, ts: id, protocol: 'TCP' });
      if ((index + 1) % 24 === 0) paint();
    }
    paint();
    samples(800, 1); // Duplicate of a retained ID.
  }, arrivals);
  const retained = arrivals.slice(-500);
  assert.deepEqual(await view(), { rows: retained.toReversed(), ids: retained });
  await page.evaluate(() => samples(1, 1)); // Reuse an evicted ID.
  retained.shift();
  retained.push(1);
  assert.deepEqual(await view(), { rows: retained.toReversed(), ids: retained });
  await page.evaluate(() => hello(1));
  assert.deepEqual(await view(), { rows: [], ids: [] });
});

async function assertFocusedRow(page, id) {
  const row = await page.evaluate(() => {
    const active = document.activeElement;
    const panel = ui.packetsBody.closest('.panel-body');
    const bounds = active.getBoundingClientRect();
    return {
      id: active.dataset.id,
      top: bounds.top,
      bottom: bounds.bottom,
      header: panel.querySelector('th').getBoundingClientRect().bottom,
      end: panel.getBoundingClientRect().top + panel.clientHeight,
    };
  });
  assert.equal(row.id, String(id));
  // Scroll offsets are rounded to pixels, while row bounds can be fractional.
  assert.ok(row.top >= row.header - 1 && row.bottom <= row.end + 1, JSON.stringify(row));
}

test('ArrowUp reveals the focused packet below the sticky header', async t => {
  const page = await dashboard(t);
  await page.evaluate(() => samples(1, 40));
  for (const [width, height] of [[320, 640], [390, 844], [1366, 768]]) {
    await page.setViewportSize({ width, height });
    await page.evaluate(() => {
      const row = ui.packetsBody.rows[10];
      row.focus();
      const panel = row.closest('.panel-body');
      const header = panel.querySelector('th').getBoundingClientRect();
      panel.scrollTop += row.getBoundingClientRect().top - header.bottom - 1;
    });
    await assertFocusedRow(page, 30);
    await page.keyboard.press('ArrowUp');
    await assertFocusedRow(page, 31);
    await page.keyboard.press('Enter');
    assert.equal(await page.evaluate(() => window.requested), 31);
  }
});

test('incoming batches keep the focused packet visible', async t => {
  const page = await dashboard(t);
  await page.evaluate(() => samples(1, 24));
  await page.focus('[aria-label^="Packet samples"]');
  await page.keyboard.press('ArrowDown');
  await assertFocusedRow(page, 24);
  await page.evaluate(() => samples(25, 24));
  await assertFocusedRow(page, 24);
});

test('eviction moves focus to the oldest remaining packet without stealing detail focus', async t => {
  const page = await dashboard(t);
  await page.evaluate(() => samples(1, 500));
  await page.evaluate(() => ui.packetsBody.lastElementChild.focus());
  await page.evaluate(() => samples(501, 24));
  await assertFocusedRow(page, 25);
  await page.keyboard.press('ArrowUp');
  await assertFocusedRow(page, 26);
  await page.keyboard.press('Space');
  await page.evaluate(() => samples(525, 24));
  assert.equal(await page.evaluate(() => document.activeElement.id), 'tabDetail');
});
