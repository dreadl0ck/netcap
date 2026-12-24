import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { SWRConfig } from 'swr';
import { NetcapProvider } from '../providers/NetcapProvider';
import { CommunityIDFilterProvider } from '../contexts/CommunityIDFilterContext';
import YaraPage from './YaraPage';
import PcapsPage from './PcapsPage';
import { initializeI18n, translate } from '../lib/i18n';
import { removedCatalogBundle } from '../lib/i18n/removed';
import type { FileInfo } from '../lib/api';

vi.mock('../components/Layout', () => ({ default: ({ title, headerAction, children }: { title: string; headerAction?: React.ReactNode; children: React.ReactNode }) => <><header><h1>{title}</h1>{headerAction}</header><main>{children}</main></> }));

const files: FileInfo[] = [
  { id: 'a', name: 'alpha.pcap', path: '/in/alpha.pcap', size: 1, modifiedTime: 0, isCompleted: true },
  { id: 'b', name: 'bravo.pcap', path: '/in/bravo.pcap', size: 1, modifiedTime: 0, isCompleted: true },
];

beforeEach(() => { initializeI18n({ locale: 'en', bundles: [removedCatalogBundle] }); window.localStorage.clear(); window.sessionStorage.clear(); });
afterEach(cleanup);

function mount(node: React.ReactNode, api: object, query: Record<string, string> = {}) {
  return render(<SWRConfig value={{ provider: () => new Map(), shouldRetryOnError: false, dedupingInterval: 0 }}><NetcapProvider config={{ backendUrl: 'http://fixture.invalid', api: {
    getInputFiles: async () => files, ...api,
  } as never, router: { pathname: '/', query, isReady: true, push: vi.fn() }, Link: ({ children }) => <>{children}</> }}><CommunityIDFilterProvider>{node}</CommunityIDFilterProvider></NetcapProvider></SWRConfig>);
}

it('titles the YARA page once', async () => {
  mount(<YaraPage />, { getStatus: async () => ({}), getYaraStatus: async () => ({ available: true, enabledRules: 0, totalRules: 0 }), getYaraRules: async () => ({ rules: [] }) });
  await waitFor(() => expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('YARA Rules'));
  expect(screen.getAllByText('YARA Rules')).toHaveLength(1);
  expect(screen.queryByTestId('yara-compiled-out')).toBeNull();
  expect(screen.queryByTestId('yara-status-error')).toBeNull();
});

it('shows a failed YARA status request without claiming the build lacks YARA', async () => {
  mount(<YaraPage />, { getStatus: async () => ({}), getYaraStatus: async () => { throw new Error('Failed to fetch YARA status'); }, getYaraRules: async () => ({ rules: [] }) });
  await waitFor(() => expect(screen.getByTestId('yara-status-error')).toHaveTextContent('Failed to fetch YARA status'));
  expect(screen.queryByTestId('yara-compiled-out')).toBeNull();
});

it('shows the compiled-out warning only when status reports YARA unavailable', async () => {
  mount(<YaraPage />, { getStatus: async () => ({}), getYaraStatus: async () => ({ available: false, enabledRules: 0, totalRules: 0 }), getYaraRules: async () => ({ rules: [] }) });
  await waitFor(() => expect(screen.getByTestId('yara-compiled-out')).toBeVisible());
  expect(screen.queryByTestId('yara-status-error')).toBeNull();
});

it('lists PCAPs without the view hint chip', async () => {
  mount(<PcapsPage />, { getStatus: async () => ({ isMultiFile: true, activeInputFile: files[0].path }) });
  await screen.findByText('alpha.pcap');
  expect(screen.queryByText(translate('ui:m_756494c0998a5b13f26b'))).toBeNull();
  expect(screen.queryByText(translate('ui:m_5a0e67cc698690f0f4e2'))).toBeNull();
});
