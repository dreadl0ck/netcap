import React from 'react';
import '@testing-library/jest-dom/vitest';
import { afterEach, expect, it, vi } from 'vitest';
import { cleanup, render, waitFor } from '@testing-library/react';
import { SWRConfig } from 'swr';
import { NetcapProvider } from '../providers';
import AlertsPage from '../pages/AlertsPage';

vi.mock('../components/Layout', () => ({ default: ({ children }: { children: React.ReactNode }) => <main>{children}</main> }));
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

it('lists the most severe alert groups first by default', async () => {
  const requests: URL[] = [];
  const bodies: Record<string, unknown> = {
    '/api/alerts/grouped': { groups: [], totalCount: 0, groupCount: 0 },
    '/api/alerts/stats': { totalAlerts: 0, groupCount: 0, bySeverity: {}, byRule: {}, recentAlerts: [], criticalAlerts: 0, lastUpdate: 0 },
    '/api/rules/offline/evaluations': { evaluations: [] },
    '/api/status': { isProcessing: false, outputDir: '', inputFiles: [], serverStarted: '', activeInputFile: '', isMultiFile: false, isLiveMode: false },
  };
  const fetcher = vi.fn(async (input: RequestInfo | URL) => {
    const url = new URL(String(input), 'http://fixture');
    requests.push(url);
    return { ok: true, status: 200, json: async () => bodies[url.pathname] ?? [] } as Response;
  });
  vi.stubGlobal('fetch', fetcher);
  render(<SWRConfig value={{ provider: () => new Map() }}><NetcapProvider config={{
    backendUrl: 'http://fixture', router: { pathname: '/alerts', query: {}, isReady: true, push: vi.fn() },
    Link: ({ href, children }) => <a href={href}>{children}</a>, fetch: fetcher,
  }}><AlertsPage /></NetcapProvider></SWRConfig>);
  await waitFor(() => expect(requests.some(url => url.pathname.endsWith('/alerts/grouped'))).toBe(true));
  const grouped = requests.find(url => url.pathname.endsWith('/alerts/grouped'))!;
  expect(grouped.searchParams.get('sortBy')).toBe('severity');
  expect(grouped.searchParams.get('sort')).toBe('desc');
});
