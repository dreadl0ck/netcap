import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { expect } from '@playwright/test';
import { qualify } from './browser-fixture.mjs';

const [base] = process.argv.slice(2);
await qualify(base, async page => {
  const sha = bytes => createHash('sha256').update(bytes).digest('hex');
  const denied = [], changes = [];
  const root = path.dirname(process.env.NETCAP_BROWSER_OUTPUT);
  const permitted = new Set(['dhcp.pcap', 'arp.pcap'].map(name => path.join(root, name)));
  await page.context().route('**/*', route => {
    const request = route.request(), url = new URL(request.url());
    if (request.method() === 'GET') return route.fallback();
    if (request.method() === 'POST' && url.origin === base && url.pathname === '/api/set-directory') {
      const {inputFile} = request.postDataJSON();
      if (permitted.has(inputFile)) {
        changes.push(path.basename(inputFile));
        return route.fallback();
      }
    }
    denied.push(`${request.method()} ${url.pathname}`);
    return route.abort();
  });
  const entry = await page.goto(`${base}/records`, {waitUntil: 'domcontentloaded', timeout: 8000});
  assert(entry?.ok());
  const selector = page.getByRole('combobox').first();
  const open = async (name, protocol, count, evidence) => {
    await expect(selector).toContainText(name);
    const reply = await page.request.get(`${base}/api/files/audit`, {maxRedirects: 0, timeout: 5000});
    assert(reply.ok());
    const inventory = await reply.json();
    assert.deepEqual(inventory.map(({type, recordCount}) => [type, recordCount]), [[protocol, count]]);
    await page.getByRole('button', {name: 'View Records', exact: true}).click();
    const dialog = page.getByRole('dialog'), rows = dialog.locator('pre');
    await expect(rows).toHaveCount(count);
    const records = (await rows.allTextContents()).map(JSON.parse);
    assert(records.some(evidence));
    await dialog.getByRole('button', {name: 'Close', exact: true}).click();
    await expect(dialog).toBeHidden();
    return records;
  };
  const select = async name => {
    await selector.press('ArrowDown');
    await page.getByRole('option', {name: new RegExp(name.replace('.', '\\.'))}).click({timeout: 5000});
  };
  const dhcp = r => r.Xid === 1511506142 && r.Hostname === 'qa-sensor';
  const arp = r => r.SrcProtocolAddress === '192.0.2.10' && r.DstProtocolAddress === '192.0.2.1';
  const first = await open('dhcp.pcap', 'DHCPv4', 6, dhcp);
  await select('arp.pcap');
  assert(!(await open('arp.pcap', 'ARP', 7, arp)).some(dhcp));
  await select('dhcp.pcap');
  const restored = await open('dhcp.pcap', 'DHCPv4', 6, dhcp);
  assert.deepEqual(restored, first);
  assert(!restored.some(arp));
  assert.deepEqual(changes, ['arp.pcap', 'dhcp.pcap']);
  assert.deepEqual(denied, []);
  const png = await page.screenshot({path: path.join(process.env.NETCAP_BROWSER_EVIDENCE, 'capture-switch.png'), timeout: 5000});
  return {entrySHA256: sha(await entry.body()), screenshotSHA256: sha(png), changes, dhcpRecords: 6, arpRecords: 7, restored: true};
});
