import { expect, test, type Page } from '@playwright/test';

const yaraRules = [{ name: 'webshells', filename: 'webshells.yar', size: 2048, enabled: true, modifiedAt: 1794000000, ruleCount: 3, description: 'Synthetic' }];

async function mock(page: Page, baseURL: string) {
  const errors: string[] = [];
  page.on('pageerror', error => errors.push(error.message));
  await page.addInitScript(() => localStorage.setItem('netcap.demoNotice.seen', '1'));
  await page.context().route('**/*', async route => {
    const url = new URL(route.request().url());
    if (url.origin !== baseURL) return route.abort();
    if (!url.pathname.startsWith('/api/')) return route.continue();
    switch (url.pathname) {
      case '/api/status': return route.fulfill({ json: { activeInputFile: '/fixture.pcap', outputDir: '/fixture', isProcessing: false, isServiceMode: true } });
      case '/api/files/input': return route.fulfill({ json: [{ path: '/fixture.pcap', name: 'fixture.pcap', isCompleted: true }] });
      case '/api/yara/status': return route.fulfill({ json: { available: true, rulesDir: '/rules', enabledRules: 1, totalRules: 1 } });
      case '/api/yara/rules': return route.fulfill({ json: { rules: yaraRules } });
      default: return route.fulfill({ json: {} });
    }
  });
  return errors;
}

async function tabBar(page: Page, path: string, first: string) {
  await page.goto(path);
  const tab = page.getByRole('tab', { name: first, exact: true });
  await expect(tab).toBeVisible();
  const tablist = page.getByRole('tablist').filter({ has: tab });
  const bar = tablist.locator('xpath=../../..');
  return {
    tab: (await tab.boundingBox())!,
    divider: await bar.evaluate(el => getComputedStyle(el).borderBottomStyle),
  };
}

test('ui-mocked: YARA tabs match the shared page tab bar', async ({ page, baseURL }) => {
  await page.setViewportSize({ width: 1400, height: 900 });
  const errors = await mock(page, baseURL!);
  const yara = await tabBar(page, '/yara', 'Rules');
  const vulns = await tabBar(page, '/vulnerabilities', 'Vulnerabilities');
  expect(yara.divider).toBe('solid');
  expect(yara.divider).toBe(vulns.divider);
  expect(Math.abs(yara.tab.height - vulns.tab.height)).toBeLessThan(1);
  // No extra page padding: tabs start at the same content edge as other pages.
  expect(Math.abs(yara.tab.x - vulns.tab.x)).toBeLessThan(1);
  expect(errors).toEqual([]);
});
