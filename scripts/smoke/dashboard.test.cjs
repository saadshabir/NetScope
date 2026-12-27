// Run the embedded dashboard with a deterministic animation clock and no network.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const vm = require('node:vm');
const html = require('node:fs').readFileSync(__dirname + '/../../web/static/index.html', 'utf8');

function dashboard(search = '') {
  const context = vm.createContext({
    URLSearchParams, window: { location: { search } }, location: {}, WebSocket: class {},
    document: { addEventListener() {}, createElement: () => ({ appendChild() {} }) },
    requestAnimationFrame() {},
  });
  const run = code => vm.runInContext(code, context);
  run(html.split('<script>')[1].split('</script>')[0]);
  run(`chart = { update() {} };
       updateFlowTable = () => {};
       Object.assign(ui, { cardAlerts: {}, cardKernelDrops: {}, cardInterfaceDrops: {},
                            cardDispatchDrops: {}, alertsEmpty: { style: {} },
                            alertsBody: {
                              children: [],
                              appendChild(row) { this.children.push(row); },
                              replaceChildren() { this.children = []; },
                            } });
       connect(); ws.onopen();`);
  function frame(seq, fields, alerts = []) {
    const tick = { mbps: 0, pps: 0, active_flows: 0, ...fields };
    run(`handleFrame(${JSON.stringify({ frame_seq: seq, tick, alerts })}); renderFrame(${seq * 2000})`);
  }
  return { run, frame, ui: run('ui') };
}

test('late join, pause, skipped frames and reconnect use capture totals', () => {
  const { run, frame, ui } = dashboard();
  frame(4, { alerts_total: 1 });
  assert.equal(ui.cardAlerts.textContent, '1');
  assert.equal(ui.alertsBody.children.length, 0);
  run('togglePause()');
  frame(8, { alerts_total: 39 }, Array(30).fill({}));
  assert.equal(ui.cardAlerts.textContent, '1');
  run('togglePause(); renderFrame(18000)');
  assert.equal(ui.cardAlerts.textContent, '39');
  assert.equal(ui.alertsBody.children.length, 24);
  run('connect(); ws.onopen()');
  assert.equal(ui.alertsBody.children.length, 0);
  frame(1, { alerts_total: 0 });
  assert.equal(ui.cardAlerts.textContent, '0');
  frame(2, { alerts_total: null });
  assert.equal(ui.cardAlerts.textContent, 'Disabled');
  frame(3, {});
  assert.equal(ui.cardAlerts.textContent, '—');
});

test('reconnect preserves paused rows until the new connection renders', () => {
  const { run, frame, ui } = dashboard();
  frame(5, { alerts_total: 7 }, [{ ts: 1 }]);
  const frozen = ui.alertsBody.children[0];
  run('togglePause(); connect(); ws.onopen()');
  frame(1, { alerts_total: 2 }, [{ ts: 2 }]);
  assert.equal(ui.cardAlerts.textContent, '7');
  assert.equal(ui.alertsBody.children[0], frozen);
  assert.equal(ui.alertsEmpty.style.display, 'none');
  run('togglePause(); renderFrame(12000)');
  assert.equal(ui.cardAlerts.textContent, '2');
  assert.equal(ui.alertsBody.children.length, 1);
  assert.notEqual(ui.alertsBody.children[0], frozen);
  run('togglePause(); connect(); ws.onopen(); togglePause(); renderFrame(14000)');
  assert.equal(ui.alertsBody.children.length, 0);
  assert.equal(ui.alertsEmpty.style.display, '');
  assert.equal(ui.cardAlerts.textContent, '—');
});

test('unavailable drops remain distinct from measured zeros', () => {
  const { frame, ui } = dashboard();
  frame(1, { kernel_drops_total: null, kernel_if_drops_total: null, dispatch_drops_total: 0 });
  assert.equal(ui.cardKernelDrops.textContent, '—');
  assert.equal(ui.cardInterfaceDrops.textContent, '—');
  assert.equal(ui.cardDispatchDrops.textContent, '0');
  frame(2, { kernel_drops_total: 0, kernel_if_drops_total: 3, dispatch_drops_total: null });
  assert.equal(ui.cardKernelDrops.textContent, '0');
  assert.equal(ui.cardInterfaceDrops.textContent, '3');
  assert.equal(ui.cardDispatchDrops.textContent, '—');
});

test('latency uses the current connection’s clock estimate in either direction', () => {
  const { run, frame, ui } = dashboard('?perf=1');
  ui.perfOverlay = {};
  run('Date.now = () => 1020');
  frame(1, { server_ts: 1100 });
  assert.match(ui.perfOverlay.textContent, /p50 --/);
  // A 20 ms round trip places the server reply at 1010 in browser time.
  run('handlePerfPong({ client_ts: 1000, server_ts: 1110 }); Date.now = () => 1520');
  frame(2, { server_ts: 1600 });
  assert.match(ui.perfOverlay.textContent, /p50 20\.0ms/);

  run('connect(); ws.onopen(); Date.now = () => 2020');
  frame(1, { server_ts: 1900 });
  assert.match(ui.perfOverlay.textContent, /p50 --/);
  run('handlePerfPong({ client_ts: 2000, server_ts: 1910 }); Date.now = () => 2540');
  frame(2, { server_ts: 2400 });
  assert.match(ui.perfOverlay.textContent, /p50 40\.0ms/);
});

test('every chart point retains its time when the history rolls over', () => {
  const { run } = dashboard();
  run(`for (let i = 0; i <= MAX_CHART_POINTS; i++) {
    renderStatsTick({ mbps: i, pps: 0, active_flows: 0 }, 1000 * i);
  }`);
  const { labels, mbps } = run('chartData');
  assert.equal(labels.length, 240);
  const time = new Intl.DateTimeFormat(undefined, {
    hour: '2-digit', minute: '2-digit', second: '2-digit'
  });
  for (let i = 0; i < labels.length; i++) {
    assert.equal(mbps[i], i + 1);
    assert.equal(labels[i], time.format(1000 * (i + 1)));
  }
});
