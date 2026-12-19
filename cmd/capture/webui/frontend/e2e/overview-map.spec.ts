import { expect, test, type Page } from '@playwright/test';

const geo = {
  version: 1, kind: 'geo', title: 'Global IP Geolocation Distribution', showLegend: false, notes: {},
  series: [{ name: 'IP Locations', data: [
    { name: 'Amsterdam', value: [4.9, 52.37, 120] }, { name: 'New York', value: [-74, 40.7, 80] },
    { name: 'Tokyo', value: [139.7, 35.7, 60] }, { name: 'Sydney', value: [151.2, -33.9, 20] },
  ] }],
};

async function mockAPI(page: Page, baseURL: string | undefined) {
  const errors: string[] = [];
  page.on('pageerror', error => errors.push(error.message));
  await page.addInitScript(() => window.localStorage.setItem('dashboard-active-view', 'overview'));
  await page.context().route('**/*', async route => {
    const url = new URL(route.request().url());
    if (url.origin !== baseURL) return route.abort();
    if (!url.pathname.startsWith('/api/')) return route.continue();
    switch (url.pathname) {
      case '/api/status': return route.fulfill({ json: { activeInputFile: '/in/alpha.pcap', outputDir: '/owned', isProcessing: false } });
      case '/api/files/input': return route.fulfill({ json: [{ name: 'alpha.pcap', path: '/in/alpha.pcap', size: 1, modifiedTime: 0, isCompleted: true }] });
      case '/api/files/audit': return route.fulfill({ json: [{ type: 'Connection', name: 'Connection.ncap.gz', recordCount: 1200 }] });
      case '/api/files/logs': return route.fulfill({ json: [] });
      case '/api/audit-stats': return route.fulfill({ json: { totalRecords: 1200, exploitCount: 0, vulnerabilityCount: 3, secretCount: 1, softwareCount: 12 } });
      case '/api/dashboards': return route.fulfill({ json: [] });
      case '/api/visualize/geo-all': return route.fulfill({ json: geo });
      default: return route.fulfill({ json: {} });
    }
  });
  return errors;
}

async function measure(page: Page) {
  const card = page.getByTestId('overview-geo-map');
  const canvas = card.locator('[data-chart="geo"] canvas').first();
  await expect(canvas).toBeVisible();
  // ECharts resizes on the next observer tick; wait until the canvas matches its box.
  await expect.poll(async () => {
    const [c, host] = await Promise.all([canvas.boundingBox(), card.locator('[data-chart="geo"]').boundingBox()]);
    return Math.abs(c!.height - host!.height) < 2 && Math.abs(c!.width - host!.width) < 2;
  }).toBe(true);
  const footer = page.getByRole('main').locator('footer').last();
  return {
    card: (await card.boundingBox())!, canvas: (await canvas.boundingBox())!,
    footer: (await footer.boundingBox())!,
    mainPadding: await page.getByRole('main').evaluate(el => parseFloat(getComputedStyle(el).paddingBottom)),
    // #root is the app's scroll container; html and body never scroll.
    scrolls: await page.evaluate(() => { const root = document.getElementById('root')!; return root.scrollHeight > root.clientHeight + 1; }),
  };
}

test('ui-mocked: the Overview map fills the remaining height and grows with the window', async ({ page, baseURL }) => {
  const errors = await mockAPI(page, baseURL);
  const heights: number[] = [];
  for (const [width, height] of [[1400, 900], [1920, 1200]]) {
    await page.setViewportSize({ width, height });
    await page.goto('/');
    const m = await measure(page);
    if (process.env.NETCAP_SHOTS) await page.screenshot({ path: `${process.env.NETCAP_SHOTS}/overview-${width}x${height}.png` });
    // Only the DB-IP attribution and the page padding sit below the card.
    expect(m.footer.y - (m.card.y + m.card.height)).toBeLessThanOrEqual(24);
    expect(height - (m.footer.y + m.footer.height) - m.mainPadding).toBeLessThanOrEqual(2);
    expect(m.scrolls).toBe(false);
    // The canvas spans the card's width, less its padding.
    expect(m.canvas.width).toBeGreaterThan(m.card.width - 48);
    heights.push(m.canvas.height);
  }
  expect(heights[1] - heights[0]).toBeGreaterThan(250);
  expect(errors).toEqual([]);
});

test('ui-mocked: on a short window the map keeps its minimum height and the page scrolls', async ({ page, baseURL }) => {
  const errors = await mockAPI(page, baseURL);
  await page.setViewportSize({ width: 900, height: 560 });
  await page.goto('/');
  const m = await measure(page);
  expect(m.card.height).toBeGreaterThanOrEqual(360);
  expect(m.scrolls).toBe(true);
  expect(errors).toEqual([]);
});
