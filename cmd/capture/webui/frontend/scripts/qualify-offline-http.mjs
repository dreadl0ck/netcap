import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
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
  const entry = await page.goto(`${base}/http`, { waitUntil: 'domcontentloaded', timeout: 8000 });
  assert(entry?.ok());
  const inventory = await page.request.get(`${base}/api/files/audit`, { maxRedirects: 0, timeout: 5000 });
  assert(inventory.ok());
  const audit = await inventory.json();
  assert.deepEqual(audit.map(({type, recordCount}) => [type, recordCount]).sort(), [['File', 1], ['HTTP', 1]]);
  const httpRow = page.getByRole('row').filter({ hasText: '/hello.txt' });
  for (const value of ['GET', '200', '24 B']) {
    await expect(httpRow.getByRole('cell', {name: value, exact: true})).toBeVisible();
  }
  const sha = bytes => createHash('sha256').update(bytes).digest('hex');
  const entrySHA256 = sha(await entry.body());
  await page.goto(`${base}/files`);
  const filename = '51e75b08a1c9ef9edcd25fc212e86142aec31d2bc5349937f9968f3d2cbefa85.txt';
  await expect(page.getByText(filename, {exact: true}).first()).toBeVisible();
  await page.getByText(filename, {exact: true}).first().click();
  const dialog = page.getByRole('dialog');
  await expect(dialog.getByText(/\b24\s*B\b/).first()).toBeVisible();
  const [download] = await Promise.all([
    page.waitForEvent('download', {timeout: 5000}),
    dialog.getByRole('button', {name: /^Download$/i}).click(),
  ]);
  const body = await readFile(await download.path());
  const payloadSHA256 = sha(body);
  assert.equal(body.length, 24);
  assert.equal(payloadSHA256, '51e75b08a1c9ef9edcd25fc212e86142aec31d2bc5349937f9968f3d2cbefa85');
  const png = await page.screenshot({path: path.join(process.env.NETCAP_BROWSER_EVIDENCE, 'http-file.png'), timeout: 5000});
  assert.deepEqual(denied, []);
  return {entrySHA256, screenshotSHA256: sha(png), httpRecords: 1, fileRecords: 1, method: 'GET', status: 200, bytes: body.length, payloadSHA256};
});
