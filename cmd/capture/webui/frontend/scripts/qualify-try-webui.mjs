import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { chromium, expect } from '@playwright/test';

const [, , base, workdir, fixtures] = process.argv;
assert.match(base, /^http:\/\/127\.0\.0\.1:\d+$/);
const [a, b] = Object.values(JSON.parse(fixtures)).sort((x, y) => x.name.localeCompare(y.name));
assert(a?.sessionId && b?.sessionId && a.sessionId !== b.sessionId && a.coverage, 'need two completed, distinct preloads, one partial');
const scoped = (path, capture = a) => `${path}?sessionId=${encodeURIComponent(capture.sessionId)}`;
const check = expect.configure({ timeout: 5000 });
const warning = /Partial packet coverage:|UDP stream retention limit:/;
const launch = process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : { channel: 'chrome' };
const browser = await chromium.launch({ ...launch, args: ['--disable-background-networking'] });
const failed = [];
let passed = 0;

async function run(name, action) {
  const context = await browser.newContext({ baseURL: base, locale: 'en-US', viewport: { width: 1600, height: 1000 }, serviceWorkers: 'block' });
  await context.tracing.start({ screenshots: true, snapshots: true });
  const errors = new Set();
  await context.route('**/*', route => {
    const url = new URL(route.request().url());
    if (url.origin === base) return route.continue();
    errors.add(`unexpected request: ${url.origin}${url.pathname}`);
    return route.abort();
  });
  await context.routeWebSocket('**/*', socket => { errors.add(`unexpected WebSocket: ${socket.url()}`); socket.close(); });
  const page = await context.newPage();
  page.setDefaultTimeout(5000);
  page.on('pageerror', error => {
    // Playwright tries to block service workers even in opaque-origin chart frames.
    if (!/sandboxed and lacks the 'allow-same-origin'/.test(error.message)) errors.add(error.message);
  });
  page.on('response', response => {
    if (response.status() >= 500) errors.add(`${response.status()} ${new URL(response.url()).pathname}`);
  });
  const filename = name.toLowerCase().replace(/[^a-z0-9]+/g, '-');
  try {
    await action(page, context);
    assert.deepEqual([...errors], []);
    await context.tracing.stop();
    console.log(`PASS ${name}`);
    passed++;
  } catch (error) {
    await page.screenshot({ path: join(workdir, `${filename}.png`) }).catch(() => {});
    await context.tracing.stop({ path: join(workdir, `${filename}.zip`) }).catch(() => {});
    console.error(`FAIL ${name}: ${error.message}`, [...errors]);
    failed.push(name);
  } finally {
    await context.close();
  }
}

async function start(page, path) {
  await page.goto(path);
  await page.getByRole('button', { name: 'Start exploring' }).click();
}

// The title bar capture selector: one capture, all captures or a custom set.
const selector = page => page.getByRole('banner').getByTestId('capture-scope-selector');
const allCaptures = /^All captures \(\d+\)$/;
const dock = page => page.getByRole('navigation', { name: 'Data', exact: true });
const dataLink = (page, name) => dock(page).getByRole('link', { name, exact: true });

async function choose(page, item) {
  await selector(page).click();
  const menu = page.getByRole('menu');
  await (typeof item === 'string' ? menu.getByRole('menuitem').filter({ hasText: item }) : menu.getByRole('menuitem', { name: item })).click();
  await check(menu).toHaveCount(0);
}

async function chooseSet(page, names) {
  await choose(page, 'Custom selection…');
  const dialog = page.getByRole('dialog', { name: 'Select captures' });
  await dialog.getByRole('button', { name: 'Select none' }).click();
  for (const name of names) await dialog.getByRole('checkbox', { name, exact: true }).check();
  await dialog.getByRole('button', { name: 'Apply' }).click();
  await check(dialog).toHaveCount(0);
}

async function storedScope(page) {
  return page.evaluate(() => JSON.parse(sessionStorage.getItem('netcap.captureScope') || 'null'));
}

async function json(request, path) {
  const response = await request.get(path, { maxRedirects: 0 });
  assert.equal(response.status(), 200, path);
  return response.json();
}

async function overviewCount(page, expected) {
  const total = page.getByText('Total Records', { exact: true });
  // StatBox cell: label row (icon + label), then the value.
  await check(total.locator('xpath=../..').getByText(expected.toLocaleString('en-US'), { exact: true })).toBeVisible();
}

async function snapshot(page, name) {
  if (process.env.NETCAP_TRY_SCREENSHOTS === '1') await page.screenshot({ path: join(workdir, `${name}.png`) });
}

const inventories = [
  ['hosts', 'Hosts', /192\.0\.2\.11/],
  ['devices', 'Devices', /02:00:00:00:00:0b/i],
  ['connections', 'Connections', /192\.0\.2\.11/],
  ['http', 'HTTP', /sample-a\.test|sample-a\.txt/],
  ['services', 'Services', /198\.51\.100\.11/],
];

const ids = new Map();
let completed = 0;
try {
  const identity = await requestIdentity();
  assert(identity.isServiceMode, 'must exercise the embedded service-mode UI');
  await run('Fresh landing aggregates completed captures', async page => {
    const [left, right] = await Promise.all([a, b].map(capture => json(page.request, scoped('/api/audit-stats', capture))));
    assert(left.totalRecords > 0 && right.totalRecords > 0);
    const chart = page.waitForResponse(response => new URL(response.url()).pathname === '/api/visualize/geo-all').catch(() => undefined);
    await start(page, '/');
    await check(selector(page)).toHaveText(`All captures (${completed})`);
    await check(page.getByTestId('capture-scope-selector')).toHaveCount(1);
    await check(page.getByRole('combobox')).toHaveCount(0);
    assert.equal(new URL(page.url()).searchParams.has('sessionId'), false);
    await overviewCount(page, left.totalRecords + right.totalRecords);
    const response = await chart;
    assert(response, 'aggregate chart did not load');
    assert.equal(response.status(), 200);
    const url = new URL(response.url());
    assert.equal(url.searchParams.get('scope'), 'all');
    assert.equal(url.searchParams.has('sessionId'), false);
    assert.equal((await response.json()).kind, 'geo');
    await check(page.getByRole('img', { name: 'Global Geolocation Chart' }).locator('canvas').first()).toBeVisible();
    await snapshot(page, 'traffic-overview');
    // Data pages keep the combined selection instead of picking a sample.
    await page.getByRole('button', { name: 'Data', exact: true }).click();
    await dataLink(page, 'Hosts').click();
    await check(page).toHaveURL('/hosts');
    await check(dock(page)).toBeVisible();
    await check(selector(page)).toHaveText(`All captures (${completed})`);
    await check(page.getByRole('cell', { name: '192.0.2.11', exact: true })).toBeVisible();
    await check(page.getByRole('cell', { name: '192.0.2.12', exact: true })).toBeVisible();
  });

  await run('Dashboard scope follows the capture URL and returns to all captures', async page => {
    const [left, right] = await Promise.all([a, b].map(capture => json(page.request, scoped('/api/audit-stats', capture))));
    await start(page, '/');
    await overviewCount(page, left.totalRecords + right.totalRecords);
    await choose(page, b.name);
    await check(page).toHaveURL(scoped('/', b));
    await check(selector(page)).toContainText(b.name);
    await overviewCount(page, right.totalRecords);
    await page.reload();
    await check(selector(page)).toContainText(b.name);
    await overviewCount(page, right.totalRecords);
    await choose(page, allCaptures);
    await check(page).toHaveURL('/');
    await check(selector(page)).toHaveText(`All captures (${completed})`);
    await overviewCount(page, left.totalRecords + right.totalRecords);
    // A capture URL beats the stored all-captures selection.
    await page.goto(scoped('/', b));
    await check(selector(page)).toContainText(b.name);
    await overviewCount(page, right.totalRecords);
    assert.deepEqual(await storedScope(page), { mode: 'single', ids: [] });
    // A custom set drops the URL session and survives a reload in this tab.
    await chooseSet(page, [a.name]);
    await check(page).toHaveURL('/');
    await check(selector(page)).toContainText(a.name);
    await overviewCount(page, left.totalRecords);
    assert.deepEqual(await storedScope(page), { mode: 'set', ids: [ids.get(a.name)] });
    await page.reload();
    await check(page).toHaveURL('/');
    await check(selector(page)).toContainText(a.name);
    await overviewCount(page, left.totalRecords);
    assert.equal(await page.evaluate(() => localStorage.getItem('netcap.captureScope')), null);
    // A custom selection has counts without a single active input.
    await page.getByRole('button', { name: 'Data', exact: true }).click();
    await dataLink(page, 'Hosts').click();
    await check(page).toHaveURL('/hosts');
    await check(page.getByRole('cell', { name: '192.0.2.11', exact: true })).toBeVisible();
    await check(page.getByRole('cell', { name: '192.0.2.12', exact: true })).toHaveCount(0);
  });

  for (const [path, label, cell] of inventories) {
    await run(`${label} shows selected capture records via navigation`, async page => {
      await start(page, `/view/${a.sessionId}`);
      await page.getByRole('button', { name: 'Data', exact: true }).click();
      await dataLink(page, label).click();
      await check(page).toHaveURL(scoped(`/${path}`));
      await check(page.getByRole('cell', { name: cell }).first()).toBeVisible();
    });
  }

  await run('Settings tabs show bundled licenses and GeoIP attribution', async page => {
    await start(page, '/');
    await page.getByRole('button', { name: 'Settings', exact: true }).click();
    const tabs = page.getByRole('tablist', { name: 'Settings', exact: true });
    const decoders = tabs.getByRole('tab', { name: 'Decoders', exact: true });
    await decoders.click();
    await check(page).toHaveURL('/decoders');
    await check(decoders).toHaveAttribute('aria-selected', 'true');
    await check(selector(page)).toHaveCount(0);
    const legal = ['https://amsterdam-technologies.com/imprint', 'https://amsterdam-technologies.com/privacy', 'https://www.geonames.org', 'https://creativecommons.org/licenses/by/4.0/'];
    const main = page.getByRole('main');
    for (const href of legal) await check(page.locator(`a[href="${href}"]`)).toHaveCount(0);
    const license = tabs.getByRole('tab', { name: 'License', exact: true });
    await license.click();
    await check(page).toHaveURL('/license');
    await check(license).toHaveAttribute('aria-selected', 'true');
    for (const href of [...legal, 'https://db-ip.com']) await check(main.locator(`a[href="${href}"]`)).toBeVisible();
    const notices = main.locator('a[href^="/legal/"]');
    await check(notices).toHaveCount(4);
    for (const link of await notices.all()) {
      const path = await link.getAttribute('href');
      const response = await page.request.get(path, { maxRedirects: 0 });
      assert.equal(response.status(), 200, path);
      assert.match(response.headers()['content-type'], /^text\/plain/, path);
    }
  });

  await run('Raw conversation keeps the request and response colors and byte offsets', async page => {
    await start(page, scoped('/connections'));
    await page.getByRole('button', { name: /192\.0\.2\.11:12000.*198\.51\.100\.11:80/ }).click();
    await page.getByRole('button', { name: 'View Raw Conversation', exact: true }).click();
    const modal = page.getByRole('dialog').filter({ hasText: 'Raw Conversation Data' });
    const get = modal.locator('span').filter({ hasText: /^GET \/sample-a\.tx$/ });
    const reply = modal.locator('span').filter({ hasText: /^HTTP\/1\.1 200 OK/ }).last();
    await check(get).toHaveCSS('color', 'rgb(255, 143, 163)');
    await check(reply).toHaveCSS('color', 'rgb(121, 184, 255)');
    await modal.getByTitle('Switch to Hex View').click();
    // The fixture's 70-byte request starts at 0; the response starts at 0x46.
    await check(modal.getByText('00000046', { exact: true })).toBeVisible();
  });

  await run('Direct inventory link selects a sample and switching survives reload', async page => {
    await start(page, '/hosts');
    await check(page).toHaveURL(scoped('/hosts'));
    await check(page.getByRole('cell', { name: '192.0.2.11', exact: true })).toBeVisible();
    await check(selector(page)).toContainText(a.name);
    await choose(page, b.name);
    await check(page).toHaveURL(scoped('/hosts', b));
    await check(page.getByRole('cell', { name: '192.0.2.12', exact: true })).toBeVisible();
    await check(page.getByRole('cell', { name: '192.0.2.11', exact: true })).toHaveCount(0);
    await page.reload();
    await check(page.getByRole('cell', { name: '192.0.2.12', exact: true })).toBeVisible();
    await check(selector(page)).toContainText(b.name);
  });

  for (const path of ['/records', '/audit']) {
    await run(`${path} has one capture selector and no coverage banner`, async page => {
      await start(page, scoped(path));
      await check(page.getByRole('main').getByText(/^HTTP$/).first()).toBeVisible();
      await check(selector(page)).toContainText(a.name);
      await check(page.getByTestId('capture-scope-selector')).toHaveCount(1);
      await check(page.getByRole('combobox')).toHaveCount(0);
      await check(page.getByText(warning)).toHaveCount(0);
      if (path === '/records') await snapshot(page, 'records');
    });
  }

  await run('Finished captures open records without live follow or live polling', async page => {
    const live = [];
    page.on('request', request => {
      const path = new URL(request.url()).pathname;
      if (path === '/api/live-capture' || path.endsWith('/follow')) live.push(path);
    });
    await start(page, scoped('/records'));
    await page.getByRole('button', { name: 'View Records: HTTP', exact: true }).click();
    await check(page.getByRole('dialog').getByText(/Showing [\d,]+ of [\d,]+ records?/)).toBeVisible();
    await check(page.getByTestId('live-record-feed')).toHaveCount(0);
    await page.goto(scoped('/'));
    await check(page.getByText('Total Records', { exact: true })).toBeVisible();
    await check(page.getByTestId('overview-live-capture')).toHaveCount(0);
    assert.deepEqual(live, []);
  });

  await run('Alerts list omits coverage panel', async page => {
    await start(page, scoped('/alerts'));
    await check(page.getByRole('main').getByText(/Total Alerts|No alerts/i).first()).toBeVisible();
    await check(page.getByText('Network detection coverage', { exact: true })).toHaveCount(0);
    await check(page.getByText(warning)).toHaveCount(0);
    await snapshot(page, 'alerts');
  });

  await run('Files list omits pipeline diagnostics and opens extracted content', async page => {
    await start(page, scoped('/files'));
    const row = page.getByRole('row').filter({ hasText: 'sample-a.txt' });
    await check(row).toBeVisible();
    await check(page.getByText(/Artifact processing:|Extraction issues|yara-x: ready|magika: ready/)).toHaveCount(0);
    await check(page.getByText(warning)).toHaveCount(0);
    await snapshot(page, 'files');
    await row.click();
    await check(page.getByRole('dialog').getByText(/Synthetic Netcap fixture for sample-a/)).toBeVisible();
  });

  await run('Aggregate and capture data exclude another visitor’s upload', async (page, context) => {
    const privateName = 'private-fixture.pcap';
    const before = await json(page.request, '/api/audit-stats?scope=all');
    const owner = await browser.newContext({ baseURL: base });
    try {
      const buffer = await readFile(join(workdir, b.name));
      const upload = await owner.request.post('/api/upload', { multipart: { file: { name: privateName, mimeType: 'application/octet-stream', buffer } } });
      assert(upload.ok(), `fixture upload returned ${upload.status()}`);
      const { sessionId } = await upload.json();
      assert(sessionId);
      await check.poll(async () => (await json(owner.request, `/api/status/${sessionId}`)).status).toBe('completed');
      const privateId = (await json(owner.request, '/api/files/input')).find(row => row.sessionId === sessionId)?.id;
      assert(privateId, 'owner inventory should list its upload');
      const own = await json(owner.request, '/api/audit-stats?scope=all');
      assert(own.totalRecords > before.totalRecords, 'owner aggregate should include its finished upload');
      await json(owner.request, `/api/audit-stats?scope=${encodeURIComponent(privateId)}`);
      assert.equal((await context.request.get(`/api/hosts?sessionId=${sessionId}`)).status(), 403);
      for (const scope of [[privateId], [ids.get(a.name), privateId]]) {
        const query = scope.map(id => `scope=${encodeURIComponent(id)}`).join('&');
        assert.equal((await context.request.get(`/api/audit-stats?${query}`)).status(), 403, query);
      }
      assert.equal((await json(page.request, '/api/files/input')).some(row => row.name === privateName || row.id === privateId), false);
      assert.equal((await json(page.request, '/api/audit-stats?scope=all')).totalRecords, before.totalRecords);
      const leaked = [];
      page.on('response', response => {
        if (response.url().includes(encodeURIComponent(privateId)) && response.ok()) leaked.push(response.url());
      });
      await start(page, '/');
      await check(selector(page)).toHaveText(`All captures (${completed})`);
      await overviewCount(page, before.totalRecords);
      await selector(page).click();
      await check(page.getByRole('menu')).toBeVisible();
      await check(page.getByRole('menuitem').filter({ hasText: privateName })).toHaveCount(0);
      await page.getByRole('menuitem', { name: 'Custom selection…' }).click();
      const dialog = page.getByRole('dialog', { name: 'Select captures' });
      await check(dialog.getByRole('checkbox')).toHaveCount(completed);
      await check(dialog.getByText(privateName)).toHaveCount(0);
      await dialog.getByRole('button', { name: 'Cancel' }).click();
      // A custom set naming the other visitor's capture keeps only the visitor's own.
      const left = await json(page.request, scoped('/api/audit-stats'));
      await page.evaluate(set => sessionStorage.setItem('netcap.captureScope', JSON.stringify({ mode: 'set', ids: set })), [ids.get(a.name), privateId]);
      await page.reload();
      await check(selector(page)).toContainText(a.name);
      await overviewCount(page, left.totalRecords);
      await check.poll(() => storedScope(page)).toEqual({ mode: 'set', ids: [ids.get(a.name)] });
      assert.deepEqual(leaked, []);
    } finally {
      await owner.close();
    }
  });
} finally {
  await browser.close();
}
console.log(JSON.stringify({ executionClass: 'integration-local', browser: browser.version(), passed, failed, evidence: workdir }));
assert.equal(failed.length, 0, failed.join(', '));

async function requestIdentity() {
  const visitor = await browser.newContext({ baseURL: base });
  try {
    const files = await json(visitor.request, '/api/files/input');
    for (const row of files) ids.set(row.name, row.id);
    completed = files.filter(row => row.isCompleted && !row.live).length;
    for (const expected of [a, b]) {
      assert(files.some(row => row.name === expected.name && row.sessionId === expected.sessionId && row.isCompleted), 'wrong fixture server');
    }
    const partial = await json(visitor.request, scoped('/api/status'));
    assert(partial.coverage && partial.udpOmittedStreams === 2, 'fixture must carry the removed diagnostics');
    return await json(visitor.request, '/api/status');
  } finally {
    await visitor.close();
  }
}
