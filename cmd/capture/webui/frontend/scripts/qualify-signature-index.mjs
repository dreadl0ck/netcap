import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { expect } from '@playwright/test';
import { qualify } from './browser-fixture.mjs';

const [base] = process.argv.slice(2);
await qualify(base, async page => {
  const methods = [];
  const reads = new Set();
  await page.route('**/*', async route => {
    const request = route.request();
    const url = new URL(request.url());
    if(url.origin===base && !url.pathname.startsWith('/_next/static/')) reads.add(url.pathname);
    if (request.method() !== 'GET') {
      methods.push(request.method());
      return route.abort();
    }
    return route.fallback();
  });
  const entry = await page.goto(`${base}/service-signatures`, {waitUntil: 'domcontentloaded', timeout: 8000});
  assert(entry?.ok());
  console.log('Opened owned signature catalogue');
  await expect(page.getByRole('textbox', { name: 'Search signature IDs, protocols or parser kinds' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Refresh catalogue and capture diagnostics' })).toBeVisible();
  console.log('Observed both catalogue controls');
  const sha = bytes => createHash('sha256').update(bytes).digest('hex');
  const entrySHA256 = sha(await entry.body());
  const repeated = await page.request.get(`${base}/service-signatures`, { maxRedirects: 0, timeout: 5000 });
  assert(repeated.ok());
  assert.equal(sha(await repeated.body()), entrySHA256);
  const png = await page.screenshot({path: path.join(process.env.NETCAP_BROWSER_EVIDENCE, 'signature-index.png'), timeout: 5000});
  assert.deepEqual(methods, []);
  return { checks: ['signature search visible', 'catalogue refresh visible'], reads:[...reads].sort(), entrySHA256, screenshotSHA256: sha(png) };
});
