import { expect, test, type Page } from '@playwright/test';

const files = [
  { id: 'cap-a', name: 'alpha.pcap', path: '/in/alpha.pcap', size: 2048, modifiedTime: 0, isCompleted: true },
  { id: 'cap-b', name: 'bravo.pcap', path: '/in/bravo.pcap', size: 4096, modifiedTime: 0, isCompleted: true },
];
const geo = {
  version: 1, kind: 'geo', title: 'Global IP Geolocation Distribution', showLegend: false, notes: {},
  series: [{ name: 'IP Locations', data: [{ name: 'BR', value: [-51.93, -14.24, 9] }, { name: 'US', value: [-95.71, 37.09, 4] }] }],
};
const connection = {
  timestampFirst: 1, timestampLast: 2, linkProto: 'Ethernet', networkProto: 'IPv4', transportProto: 'TCP', applicationProto: '',
  srcMAC: '', dstMAC: '', srcIP: '192.0.2.1', srcPort: '50000', dstIP: '200.160.2.3', dstPort: '443', totalSize: 1000, appPayloadSize: 0,
  numPackets: 4, duration: 1, bytesClientToServer: 0, bytesServerToClient: 0, applications: [], isExternal: true,
};

/** Mocks the API and records every /api/connections query. */
async function mockAPI(page: Page, baseURL: string | undefined, scope?: object) {
  const connections: URLSearchParams[] = [];
  const errors: string[] = [];
  page.on('pageerror', error => errors.push(error.message));
  await page.addInitScript(stored => {
    window.localStorage.setItem('dashboard-active-view', 'overview');
    if (stored) window.sessionStorage.setItem('netcap.captureScope', JSON.stringify(stored));
  }, scope);
  await page.context().route('**/*', async route => {
    const url = new URL(route.request().url());
    if (url.origin !== baseURL) return route.abort();
    if (!url.pathname.startsWith('/api/')) return route.continue();
    switch (url.pathname) {
      case '/api/status': return route.fulfill({ json: { activeInputFile: files[0].path, outputDir: '/owned', isProcessing: false, isMultiFile: true } });
      case '/api/files/input': return route.fulfill({ json: files });
      case '/api/files/audit': return route.fulfill({ json: [{ type: 'Connection', name: 'Connection.ncap.gz', recordCount: 12 }] });
      case '/api/files/logs': return route.fulfill({ json: [] });
      case '/api/dashboards': return route.fulfill({ json: [] });
      case '/api/visualize/geo-all': return route.fulfill({ json: geo });
      case '/api/connections': connections.push(url.searchParams); return route.fulfill({ json: { connections: [connection], totalCount: 1 } });
      default: return route.fulfill({ json: {} });
    }
  });
  return { connections, errors };
}

/** Clicks the map at a longitude/latitude, projected by the chart itself. */
async function clickMap(page: Page, lonLat: [number, number]) {
  const host = page.getByTestId('overview-geo-map').locator('[data-chart="geo"]');
  await expect(host.locator('canvas').first()).toBeVisible();
  await expect.poll(() => host.evaluate(el => Boolean((el as HTMLElement & { netcapChart?: unknown }).netcapChart))).toBe(true);
  // ECharts lays the map out once it has a size; wait for a stable projection.
  const point = await host.evaluate((el, at) => new Promise<number[]>(resolve => {
    const chart = (el as HTMLElement & { netcapChart: { convertToPixel: (finder: object, value: number[]) => number[] } }).netcapChart;
    setTimeout(() => resolve(chart.convertToPixel({ geoIndex: 0 }, at)), 500);
  }), lonLat);
  const box = (await host.boundingBox())!;
  await page.mouse.click(box.x + point[0], box.y + point[1]);
}

test('ui-mocked: clicking a country on the overview map opens its connections in the current capture', async ({ page, baseURL }) => {
  const { connections, errors } = await mockAPI(page, baseURL);
  await page.setViewportSize({ width: 1400, height: 900 });
  await page.goto('/');
  // Germany has no traffic: nothing happens.
  await clickMap(page, [10.45, 51.16]);
  await page.waitForTimeout(300);
  expect(new URL(page.url()).pathname).toBe('/');
  // The Brazilian region, away from its marker.
  await clickMap(page, [-62, -6]);
  await expect(page).toHaveURL(/\/connections\?country=BR$/);
  await expect(page.getByTestId('connections-country-filter')).toHaveText('Country: Brazil');
  await expect.poll(() => connections.some(q => q.get('country') === 'BR')).toBe(true);
  expect(connections.filter(q => q.get('country') === 'BR').every(q => q.getAll('scope').length === 0)).toBe(true);
  await expect(page.getByRole('cell', { name: /200\.160\.2\.3/ }).first()).toBeVisible();
  // Removing the chip clears the URL and the request filter.
  await page.getByTestId('connections-country-filter').locator('svg').click();
  await expect(page).toHaveURL(/\/connections$/);
  await expect.poll(() => connections.at(-1)?.has('country')).toBe(false);
  expect(errors).toEqual([]);
});

test('ui-mocked: a map marker keeps an All captures selection', async ({ page, baseURL }) => {
  const { connections, errors } = await mockAPI(page, baseURL, { mode: 'all', ids: [] });
  await page.setViewportSize({ width: 1400, height: 900 });
  await page.goto('/');
  await expect(page.getByTestId('capture-scope-selector')).toHaveText(/All captures \(2\)/);
  await clickMap(page, [-51.93, -14.24]);
  await expect(page).toHaveURL(/\/connections\?country=BR$/);
  await expect(page.getByTestId('connections-country-filter')).toBeVisible();
  await expect.poll(() => connections.some(q => q.get('country') === 'BR')).toBe(true);
  expect(connections.filter(q => q.get('country') === 'BR').every(q => q.getAll('scope').join() === 'all')).toBe(true);
  expect(errors).toEqual([]);
});
