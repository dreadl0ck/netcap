import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { expect } from '@playwright/test';
import { qualify } from './browser-fixture.mjs';

const [base] = process.argv.slice(2);
await qualify(base, async page => {
  const denied = [];
  await page.route('**/*', route => {
    if (route.request().method() === 'GET') return route.fallback();
    denied.push(route.request().method());
    return route.abort();
  });
  const entry = await page.goto(`${base}/records`, { waitUntil: 'domcontentloaded', timeout: 8000 });
  assert(entry?.ok());
  const tls = page.getByText(/^TLS\s*Client\s*Hello$/, { exact: true });
  await expect(tls).toBeVisible();
  const inventory = await page.request.get(`${base}/api/files/audit`, { maxRedirects: 0, timeout: 5000 });
  assert(inventory.ok());
  const audit = await inventory.json();
  assert.deepEqual(audit.map(({type, recordCount}) => ({type, recordCount})), [{type: 'TLSClientHello', recordCount: 1}]);
  await tls.click();
  const records = page.getByRole('dialog');
  await expect(records.getByText(/updates\.packetlab\.test/).first()).toBeVisible();
  await expect(records.getByText(/http\/1\.1/).first()).toBeVisible();
  const sha = bytes => createHash('sha256').update(bytes).digest('hex');
  const png = await page.screenshot({path: path.join(process.env.NETCAP_BROWSER_EVIDENCE, 'tls-hello.png'), timeout: 5000});
  assert.deepEqual(denied, []);
  return { entrySHA256: sha(await entry.body()), screenshotSHA256: sha(png), clientHellos: 1, httpRecords: 0, sni: 'updates.packetlab.test', alpn: 'http/1.1' };
});
