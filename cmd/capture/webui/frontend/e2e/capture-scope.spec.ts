import { expect, test, type Page } from '@playwright/test';

const files = [
  { id: 'cap-a', name: 'alpha.pcap', path: '/in/alpha.pcap', size: 2048, modifiedTime: 0, isCompleted: true },
  { id: 'cap-b', name: 'bravo.pcap', path: '/in/bravo.pcap', size: 4096, modifiedTime: 0, isCompleted: true },
];
const host = (addr: string, captures?: { id: string; name: string }[]) => ({
  addr, isInternal: true, numPackets: 10, bytes: 1000, timestampFirst: 0, timestampLast: 0, geolocation: '', dnsNames: [], applications: [],
  protocolsCount: 1, contactedPortsCount: 1, snisCount: 0, srcPortsCount: 1, dstPortsCount: 1, topProtocols: [], topContactedPorts: [], ...(captures ? { captures } : {}),
});

/** Mocks the capture API and records every scope a capture request carried. */
async function mockAPI(page: Page, baseURL: string | undefined, yaraScan?: () => { status: number; json: unknown }) {
  const scopes: Record<string, string[][]> = {};
  const errors: string[] = [];
  page.on('pageerror', error => errors.push(error.message));
  await page.context().route('**/*', async route => {
    const url = new URL(route.request().url());
    if (url.origin !== baseURL) return route.abort();
    if (!url.pathname.startsWith('/api/')) return route.continue();
    (scopes[url.pathname] ??= []).push(url.searchParams.getAll('scope'));
    const multi = url.searchParams.getAll('scope').length > 0 && url.searchParams.get('scope') !== 'current';
    switch (url.pathname) {
      case '/api/status': return route.fulfill({ json: { activeInputFile: files[0].path, outputDir: '/owned', isProcessing: false, isMultiFile: true } });
      case '/api/files/input': return route.fulfill({ json: files });
      case '/api/version': return route.fulfill({ json: { version: 'ui-mocked' } });
      case '/api/alerts/stats': return route.fulfill({ json: { totalAlerts: 0, groupCount: 0, bySeverity: {}, byRule: {}, recentAlerts: [] } });
      case '/api/dbs/status': return route.fulfill({ json: { satisfied: true, missing: [] } });
      case '/api/hosts': return route.fulfill({ json: multi
        ? { hosts: [host('192.0.2.1', [{ id: 'cap-a', name: 'alpha.pcap' }, { id: 'cap-b', name: 'bravo.pcap' }]), host('192.0.2.2', [{ id: 'cap-b', name: 'bravo.pcap' }])], totalCount: 2 }
        : { hosts: [host('192.0.2.1')], totalCount: 1 } });
      case '/api/yara/status': return route.fulfill({ json: { available: true, enabledRules: 1, totalRules: 1 } });
      case '/api/yara/rules': return route.fulfill({ json: { rules: [{ name: 'fixture', filename: 'fixture.yar', enabled: true, size: 1 }] } });
      case '/api/yara/scan': { const answer = yaraScan?.() ?? { status: 200, json: multi
        ? { results: [{ filePath: 'alpha.txt', fileName: 'alpha.txt', matches: [], scanTimeMs: 1, state: 'completed', captures: [{ id: 'cap-a', name: 'alpha.pcap' }] }, { filePath: 'bravo.txt', fileName: 'bravo.txt', matches: ['eicar'], scanTimeMs: 1, state: 'completed', captures: [{ id: 'cap-b', name: 'bravo.pcap' }] }], totalFiles: 2, filesScanned: 2, totalMatches: 1, scanTimeMs: 2, state: 'complete', captures: [{ id: 'cap-a', name: 'alpha.pcap' }, { id: 'cap-b', name: 'bravo.pcap' }] }
        : { results: [], totalFiles: 0, filesScanned: 0, totalMatches: 0, scanTimeMs: 1, state: 'complete' } }; return route.fulfill({ status: answer.status, json: answer.json }); }
      case '/api/rules': return route.fulfill({ json: { rules: [{ id: 'http-get', name: 'http-get', description: '', type: 'HTTP', expression: 'Method == "GET"', severity: 'high', mitre: [], tags: [], enabled: true }] } });
      case '/api/rules/offline/packs': return route.fulfill({ status: 404, json: { error: 'not found' } });
      case '/api/rules/execute':
      case '/api/rules/execute-all': return route.fulfill({ json: multi
        ? { success: true, message: 'ok', alertsCount: 3, recordsRead: 5, totalAlerts: 3, totalRecords: 5, executionTimeMs: 4, ruleResults: [{ ruleName: 'http-get', alertsCount: 3, recordsRead: 5, success: true, executionTimeMs: 4 }], captures: [{ id: 'cap-a', name: 'alpha.pcap' }, { id: 'cap-b', name: 'bravo.pcap' }], captureResults: [{ capture: { id: 'cap-a', name: 'alpha.pcap' }, success: true, alertsCount: 2, recordsRead: 3, executionTimeMs: 2 }, { capture: { id: 'cap-b', name: 'bravo.pcap' }, success: true, alertsCount: 1, recordsRead: 2, executionTimeMs: 2 }] }
        : { success: true, message: 'ok', alertsCount: 2, recordsRead: 3, totalAlerts: 2, totalRecords: 3, executionTimeMs: 2, ruleResults: [{ ruleName: 'http-get', alertsCount: 2, recordsRead: 3, success: true, executionTimeMs: 2 }] } });
      default: return route.fulfill({ json: {} });
    }
  });
  return { scopes, errors };
}

test('ui-mocked: All captures scopes data requests and adds a Capture column to Hosts', async ({ page, baseURL }) => {
  const { scopes, errors } = await mockAPI(page, baseURL);
  await page.goto('/hosts');
  const selector = page.getByTestId('capture-scope-selector');
  await expect(selector).toHaveText(/alpha\.pcap/);
  await expect(page.getByRole('cell', { name: '192.0.2.1' })).toBeVisible();
  await expect(page.getByRole('columnheader', { name: 'Capture' })).toHaveCount(0);
  await selector.click();
  await page.getByRole('menuitem', { name: 'All captures (2)' }).click();
  await expect(selector).toHaveText(/All captures \(2\)/);
  await expect(page.getByRole('cell', { name: '192.0.2.2' })).toBeVisible();
  expect(scopes['/api/hosts'].at(-1)).toEqual(['all']);
  expect(scopes['/api/status'].at(-1)).toEqual([]);
  await expect(page.getByRole('columnheader', { name: 'Capture' })).toBeVisible();
  const row = page.getByRole('row').filter({ hasText: '192.0.2.1' });
  await expect(row.getByText('alpha.pcap')).toBeVisible();
  await expect(row.getByText('+1')).toBeVisible();
  // The selection survives navigation and reload.
  await page.reload();
  await expect(page.getByTestId('capture-scope-selector')).toHaveText(/All captures \(2\)/);
  expect(errors).toEqual([]);
});

test('ui-mocked: a custom capture set sends one scope per capture', async ({ page, baseURL }) => {
  const { scopes } = await mockAPI(page, baseURL);
  await page.goto('/hosts');
  const selector = page.getByTestId('capture-scope-selector');
  await expect(selector).toHaveText(/alpha\.pcap/);
  await selector.click();
  await page.getByRole('menuitem', { name: 'Custom selection…' }).click();
  const dialog = page.getByRole('dialog', { name: 'Select captures' });
  await dialog.getByRole('checkbox', { name: 'bravo.pcap' }).check();
  await dialog.getByRole('button', { name: 'Apply' }).click();
  await expect(selector).toHaveText(/2 captures/);
  await expect(page.getByRole('cell', { name: '192.0.2.2' })).toBeVisible();
  expect(scopes['/api/hosts'].at(-1)).toEqual(['cap-a', 'cap-b']);
});

test('ui-mocked: detection rules run across all captures and a custom set', async ({ page, baseURL }) => {
  const { scopes, errors } = await mockAPI(page, baseURL);
  await page.goto('/rules');
  const selector = page.getByTestId('capture-scope-selector');
  await expect(selector).toHaveText(/alpha\.pcap/);
  await selector.click();
  await page.getByRole('menuitem', { name: 'All captures (2)' }).click();
  await expect(selector).toHaveText(/All captures \(2\)/);
  await expect(page.getByRole('button', { name: 'Execute All Rules' })).toBeEnabled();
  await page.getByRole('button', { name: 'Execute All Rules' }).click();
  await expect(page.getByTestId('rule-capture-results')).toBeVisible();
  await expect(page.getByTestId('rule-capture-results').getByText('alpha.pcap')).toBeVisible();
  await expect(page.getByTestId('rule-capture-results').getByText('bravo.pcap')).toBeVisible();
  await expect(page.getByText('This action works on one capture at a time. Pick one capture in the title bar.')).toHaveCount(0);
  expect(scopes['/api/rules/execute-all'].at(-1)).toEqual(['all']);
  const executeRule = page.getByRole('row').filter({ hasText: 'http-get' }).getByRole('button').last();
  await expect(executeRule).toBeEnabled();
  await executeRule.click();
  expect(scopes['/api/rules/execute'].at(-1)).toEqual(['all']);
  await expect(page.getByTestId('rule-capture-results').getByText('alpha.pcap')).toBeVisible();
  await selector.click();
  await page.getByRole('menuitem', { name: 'Custom selection…' }).click();
  const dialog = page.getByRole('dialog', { name: 'Select captures' });
  await dialog.getByRole('checkbox', { name: 'bravo.pcap' }).check();
  await dialog.getByRole('button', { name: 'Apply' }).click();
  await expect(selector).toHaveText(/2 captures/);
  await page.getByRole('button', { name: 'Execute All Rules' }).click();
  expect(scopes['/api/rules/execute-all'].at(-1)).toEqual(['cap-a', 'cap-b']);
  await executeRule.click();
  expect(scopes['/api/rules/execute'].at(-1)).toEqual(['cap-a', 'cap-b']);
  await expect(page.getByTestId('rule-capture-results').getByText('bravo.pcap')).toBeVisible();
  expect(errors).toEqual([]);
});

test('ui-mocked: YARA scans run across all captures and a custom set', async ({ page, baseURL }) => {
  const { scopes, errors } = await mockAPI(page, baseURL);
  await page.goto('/yara');
  await expect(page.getByTestId('yara-compiled-out')).toHaveCount(0);
  await expect(page.getByTestId('yara-status-error')).toHaveCount(0);
  const selector = page.getByTestId('capture-scope-selector');
  await selector.click();
  await page.getByRole('menuitem', { name: 'All captures (2)' }).click();
  await expect(selector).toHaveText(/All captures \(2\)/);
  expect(scopes['/api/yara/status'].at(-1)).toEqual([]);
  expect(scopes['/api/yara/rules'].at(-1)).toEqual([]);
  await page.getByRole('tab', { name: 'Scan Results' }).click();
  const scan = page.getByRole('button', { name: 'Scan All Files' });
  await expect(scan).toBeEnabled();
  await scan.click();
  expect(scopes['/api/yara/scan'].at(-1)).toEqual(['all']);
  await expect(page.getByRole('columnheader', { name: 'Capture' })).toBeVisible();
  await expect(page.getByRole('row').filter({ hasText: 'bravo.txt' }).getByText('bravo.pcap')).toBeVisible();
  await expect(page.getByText('This action works on one capture at a time. Pick one capture in the title bar.')).toHaveCount(0);
  await selector.click();
  await page.getByRole('menuitem', { name: 'Custom selection…' }).click();
  const dialog = page.getByRole('dialog', { name: 'Select captures' });
  await dialog.getByRole('checkbox', { name: 'bravo.pcap' }).check();
  await dialog.getByRole('button', { name: 'Apply' }).click();
  await expect(selector).toHaveText(/2 captures/);
  await page.getByRole('tab', { name: 'Scan Results' }).click();
  await page.getByRole('button', { name: 'Scan All Files' }).click();
  expect(scopes['/api/yara/scan'].at(-1)).toEqual(['cap-a', 'cap-b']);
  expect(errors).toEqual([]);
});

test('ui-mocked: a failed YARA status request is not shown as a missing YARA build', async ({ page, baseURL }) => {
  await page.context().route('**/*', async route => {
    const url = new URL(route.request().url());
    if (url.origin !== baseURL) return route.abort();
    if (!url.pathname.startsWith('/api/')) return route.continue();
    switch (url.pathname) {
      case '/api/status': return route.fulfill({ json: { activeInputFile: files[0].path, outputDir: '/owned', isProcessing: false, isMultiFile: true } });
      case '/api/files/input': return route.fulfill({ json: files });
      case '/api/version': return route.fulfill({ json: { version: 'ui-mocked' } });
      case '/api/alerts/stats': return route.fulfill({ json: { totalAlerts: 0, groupCount: 0, bySeverity: {}, byRule: {}, recentAlerts: [] } });
      case '/api/dbs/status': return route.fulfill({ json: { satisfied: true, missing: [] } });
      case '/api/yara/status': return route.fulfill({ status: 500, json: { error: 'status failed' } });
      case '/api/yara/rules': return route.fulfill({ json: { rules: [] } });
      default: return route.fulfill({ json: {} });
    }
  });
  await page.goto('/yara');
  await expect(page.getByTestId('yara-status-error')).toHaveText('Failed to fetch YARA status');
  await expect(page.getByText('YARA support is not available in this build.')).toHaveCount(0);
});

test('ui-mocked: a compiled-out YARA build still shows the build warning', async ({ page, baseURL }) => {
  await page.context().route('**/*', async route => {
    const url = new URL(route.request().url());
    if (url.origin !== baseURL) return route.abort();
    if (!url.pathname.startsWith('/api/')) return route.continue();
    switch (url.pathname) {
      case '/api/status': return route.fulfill({ json: { activeInputFile: files[0].path, outputDir: '/owned', isProcessing: false, isMultiFile: true } });
      case '/api/files/input': return route.fulfill({ json: files });
      case '/api/version': return route.fulfill({ json: { version: 'ui-mocked' } });
      case '/api/alerts/stats': return route.fulfill({ json: { totalAlerts: 0, groupCount: 0, bySeverity: {}, byRule: {}, recentAlerts: [] } });
      case '/api/dbs/status': return route.fulfill({ json: { satisfied: true, missing: [] } });
      case '/api/yara/status': return route.fulfill({ json: { available: false, enabledRules: 0, totalRules: 0 } });
      case '/api/yara/rules': return route.fulfill({ json: { rules: [] } });
      default: return route.fulfill({ json: {} });
    }
  });
  await page.goto('/yara');
  await expect(page.getByTestId('yara-compiled-out')).toBeVisible();
  await expect(page.getByTestId('yara-status-error')).toHaveCount(0);
});

test('ui-mocked: single-capture actions stay gated in multi mode', async ({ page, baseURL }) => {
  await mockAPI(page, baseURL);
  await page.goto('/files');
  const selector = page.getByTestId('capture-scope-selector');
  await selector.click();
  await page.getByRole('menuitem', { name: 'All captures (2)' }).click();
  await expect(page.getByRole('button', { name: 'Download All' })).toBeDisabled();
  await page.getByRole('button', { name: 'Download All' }).locator('..').hover();
  await expect(page.getByRole('tooltip')).toHaveText('Select one capture to use this action.');
});
