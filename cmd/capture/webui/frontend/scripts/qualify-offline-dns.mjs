import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { expect } from '@playwright/test';
import { qualify } from './browser-fixture.mjs';

const [base] = process.argv.slice(2);
await qualify(base, async page => {
  const denied = [];
  await page.context().route('**/*', route => {
    if (route.request().method() === 'GET') return route.fallback();
    denied.push(route.request().method());
    return route.abort();
  });
  const entry = await page.goto(`${base}/records`, {waitUntil: 'domcontentloaded', timeout: 8000});
  assert(entry?.ok());
  const inventory = await page.request.get(`${base}/api/files/audit`, {maxRedirects: 0, timeout: 5000});
  assert(inventory.ok());
  assert.deepEqual((await inventory.json()).map(({type, recordCount}) => [type, recordCount]), [['DNS', 5]]);
  await page.getByText('DNS', {exact: true}).last().click();
  const records = page.getByRole('dialog');
  const rows = records.locator('pre');
  await expect(rows).toHaveCount(5);
  const observations = (await rows.allTextContents()).map(JSON.parse);
  const answered = observations.filter(row => row.TransactionStatus === 'answered');
  assert.deepEqual(answered.map(row => [row.Questions[0].Name, row.QueryTransmissions, row.RTT]), [
    ['printer.packetlab.test', 2, 20_000_000],
    ['updates.packetlab.test', 1, 12_000_000],
  ]);
  const printer = rows.filter({hasText: 'printer.packetlab.test'}).filter({hasText: /"TransactionStatus":\s*"answered"/});
  await printer.getByText('20000000', {exact: true}).scrollIntoViewIfNeeded();
  await expect(printer).toBeVisible();
  const sha = bytes => createHash('sha256').update(bytes).digest('hex');
  const png = await page.screenshot({path: path.join(process.env.NETCAP_BROWSER_EVIDENCE, 'dns-retry.png'), timeout: 5000});
  assert.deepEqual(denied, []);
  return {entrySHA256: sha(await entry.body()), screenshotSHA256: sha(png), dnsRecords: 5, printerRTTMs: 20, printerTransmissions: 2, updatesTransmissions: 1};
});
