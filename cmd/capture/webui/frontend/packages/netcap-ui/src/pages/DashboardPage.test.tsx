import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { act, cleanup, render, screen, waitFor } from '@testing-library/react';
import { SWRConfig } from 'swr';
import { NetcapProvider } from '../providers/NetcapProvider';
import { CommunityIDFilterProvider } from '../contexts/CommunityIDFilterContext';
import DashboardPage from './DashboardPage';
import { getCaptureScope, scopeCaptureURL, setCaptureScope } from '../lib/captureSelection';
import { initializeI18n, translate } from '../lib/i18n';
import type { FileInfo } from '../lib/api';

vi.mock('../components/Layout', () => ({ default: ({ title, headerAction, children }: { title: string; headerAction?: React.ReactNode; children: React.ReactNode }) => <><header><h1>{title}</h1>{headerAction}</header><main>{children}</main></> }));
vi.mock('../components/OverviewView', () => ({ default: ({ scope }: { scope: string }) => <output data-testid="overview-scope">{scope}</output> }));
vi.mock('../components/DashboardViewTabs', () => ({ default: () => null, OVERVIEW_VIEW_ID: 'overview' }));

const files: FileInfo[] = [
  { id: 'a', name: 'alpha.pcap', path: '/in/alpha.pcap', size: 1, modifiedTime: 0, isCompleted: true },
  { id: 'b', name: 'bravo.pcap', path: '/in/bravo.pcap', size: 1, modifiedTime: 0, isCompleted: true },
];

beforeEach(() => { initializeI18n({ locale: 'en' }); window.localStorage.clear(); window.sessionStorage.clear(); });
afterEach(() => { cleanup(); setCaptureScope({ mode: 'single', ids: [] }); });

function mount(node: React.ReactNode, api: object, query: Record<string, string> = {}) {
  return render(<SWRConfig value={{ provider: () => new Map(), shouldRetryOnError: false, dedupingInterval: 0 }}><NetcapProvider config={{ backendUrl: 'http://fixture.invalid', api: {
    getInputFiles: async () => files, listDashboards: async () => [], ...api,
  } as never, router: { pathname: '/', query, isReady: true, push: vi.fn() }, Link: ({ children }) => <>{children}</> }}><CommunityIDFilterProvider>{node}</CommunityIDFilterProvider></NetcapProvider></SWRConfig>);
}

it('drives the Dashboard from the global capture selection instead of an in-page selector', async () => {
  mount(<DashboardPage />, { getStatus: async () => ({ activeInputFile: files[0].path }) });
  await waitFor(() => expect(screen.getByTestId('overview-scope')).toHaveTextContent('current'));
  expect(screen.queryByRole('combobox')).toBeNull();
  expect(screen.queryByText(translate('ui:m_b0a6d8ea700eac59739c'))).toBeNull();
  // 'current' is rewritten to the selection by the API client.
  act(() => setCaptureScope({ mode: 'all', ids: [] }));
  expect(screen.getByTestId('overview-scope')).toHaveTextContent('current');
  cleanup();
  setCaptureScope({ mode: 'single', ids: [] });
  // A service landing without a session has no single capture and aggregates:
  // explicitly at first, then through the stored 'all' selection.
  mount(<DashboardPage />, { getStatus: async () => ({ isServiceMode: true, activeInputFile: '' }) });
  await waitFor(() => expect(getCaptureScope()).toEqual({ mode: 'all', ids: [] }));
  expect(screen.getByTestId('overview-scope')).toHaveTextContent('current');
  expect(new URL(scopeCaptureURL('/api/stats')).searchParams.getAll('scope')).toEqual(['all']);
});

it('aggregates a service landing before the selection is stored', async () => {
  let status: (value: object) => void = () => {};
  mount(<DashboardPage />, { getStatus: () => new Promise(resolve => { status = resolve; }), getInputFiles: () => new Promise(() => {}) });
  act(() => status({ isServiceMode: true, activeInputFile: '' }));
  await waitFor(() => expect(screen.getByTestId('overview-scope')).toHaveTextContent('all'));
});
