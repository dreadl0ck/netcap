import { afterEach, expect, it, vi } from 'vitest';
import { act, cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { SWRConfig } from 'swr';
import { NetcapProvider } from '../providers/NetcapProvider';
import DomainsPage from './DomainsPage';
import FilesPage from './FilesPage';
import ConnectionsPage from './ConnectionsPage';
import RecordsPage from './RecordsPage';

vi.mock('../components/Layout', () => ({ default: ({ children }: { children: React.ReactNode }) => <>{children}</> }));
vi.mock('../components/FileSelectorHeader', () => ({ default: () => null }));
vi.mock('../components/ArtifactAnalysisPanel', () => ({ default: () => null }));
vi.mock('../components/ResponsiveDataView', () => ({ default: ({ desktopTable }: { desktopTable: React.ReactNode }) => desktopTable }));
vi.mock('../contexts/CommunityIDFilterContext', () => ({ useCommunityIDFilter: () => ({ selectedCommunityIDs: new Set(), isFilterActive: false }) }));
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

function mount(page: React.ReactNode, api: object, pathname: string) {
  render(<SWRConfig value={{ provider: () => new Map(), shouldRetryOnError: false }}><NetcapProvider config={{ backendUrl: 'http://fixture.invalid', api: {
    getStatus: async () => ({}), getInputFiles: async () => [], ...api,
  } as never, router: { pathname, query: {}, isReady: true, push: vi.fn() }, Link: ({children}) => <>{children}</> }}>{page}</NetcapProvider></SWRConfig>);
}

it('previews the named HTTP file and restores focus to its preview button', async () => {
  const files = ['first.txt', 'second.txt'].map(name => ({ name, path: `files/${name}`, protocol: 'HTTP', mimeType: 'text/plain', size: 12 }));
  const fetcher = vi.fn(async () => new Response('fictional preview'));
  vi.stubGlobal('fetch', fetcher);
  mount(<FilesPage />, { getExtractedFiles: async () => ({ files, totalCount: 2 }), downloadExtractedFile: (path: string) => `fixture:${path}` }, '/files');
  const user = userEvent.setup();
  const preview = await screen.findByRole('button', { name: /preview.*second\.txt/i });
  act(() => preview.focus());
  await user.keyboard('[Space]');
  expect(await screen.findByText('fictional preview')).toBeVisible();
  expect(fetcher.mock.calls).toEqual([['fixture:files/second.txt']]);
  await user.keyboard('{Escape}');
  expect(preview).toHaveFocus();
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
});

it('passes the disclosed connection to the keyboard-activated note action', async () => {
  const connections = [1, 2].map(n => ({ srcIP: `192.0.2.${n}`, dstIP: '192.0.2.53', srcPort: 53000, dstPort: 53, transportProto: 'UDP', numPackets: n, totalSize: 64, timestampFirst: 1, timestampLast: 2, duration: 1 }));
  const note = vi.fn();
  const network = vi.fn(() => { throw Error('Unexpected request'); });
  vi.stubGlobal('fetch', network);
  mount(<ConnectionsPage rowActions={row => <button onClick={() => note(row.srcIP)}>Attach note</button>} />, {
    getCaptureInventory: async (path: string) => path === 'secrets' ? { secrets: [] } : { connections, totalCount: 2 },
  }, '/connections');
  const user = userEvent.setup();
  const details = await screen.findByRole('button', { name: /Details: 192\.0\.2\.2:/, expanded: false });
  act(() => details.focus());
  await user.keyboard('[Space]');
  act(() => screen.getByRole('button', { name: 'Attach note' }).focus());
  await user.keyboard('[Space]');
  expect(note).toHaveBeenCalledWith('192.0.2.2');
  expect(screen.getByRole('button', { name: /Details: 192\.0\.2\.1:/ })).toHaveAttribute('aria-expanded', 'false');
  expect(network).not.toHaveBeenCalled();
});

it('tabs out of the protocol filter and moves between passive record details', async () => {
  const network = vi.fn(() => { throw Error('Unexpected request'); });
  vi.stubGlobal('fetch', network);
  mount(<RecordsPage />, {
    getAuditFiles: async () => [{ type: 'DNS', name: 'dns.ncap', size: 128, recordCount: 2 }],
    getAuditRecordFields: async () => ({ fields: [], helpers: [] }), getAuditRecordFieldValues: async () => ({ fieldValues: {} }),
    streamAuditRecords: (_type: string, _start: number, _limit: number, record: (r: object) => void, _progress: unknown, done: (n: number) => void) => {
      record({ Name: 'alpha.invalid' }); record({ Name: 'beta.invalid' }); done(2); return { close: vi.fn() };
    },
  }, '/records');
  const user = userEvent.setup();
  const view = await screen.findByRole('button', { name: /view.*DNS/i });
  act(() => view.focus());
  await user.keyboard('{Enter}');
  const first = await screen.findByRole('article', { name: 'DNS #1' });
  const filter = screen.getByRole('combobox');
  act(() => filter.focus());
  await user.tab();
  expect(filter).not.toHaveFocus();
  act(() => first.focus());
  await user.tab();
  expect(screen.getByRole('article', { name: 'DNS #2' })).toHaveFocus();
  expect(screen.getByText(/beta\.invalid/)).toBeVisible();
  await user.keyboard('{Escape}');
  expect(view).toHaveFocus();
  expect(network).not.toHaveBeenCalled();
});

it('tabs between named disclosures and opens only the focused domain', async () => {
  const network = vi.fn(() => { throw Error('Unexpected network request'); });
  vi.stubGlobal('fetch', network);
  const domains = ['alpha.invalid', 'beta.invalid'].map((domain, i) => ({ domain, queryCount: 2 - i, uniqueClients: 1, source: 'DNS', recordTypes: ['A'], resolvedIPs: ['192.0.2.1'] }));
  const user = userEvent.setup();
  mount(<DomainsPage />, { getCaptureInventory: async () => ({ domains, totalCount: domains.length }) }, '/domains');
  const first = await screen.findByRole('button', { name: 'Details: alpha.invalid' });
  act(() => first.focus());
  const details = screen.getByRole('button', { name: 'Details: beta.invalid', expanded: false });
  await user.tab();
  expect(details).toHaveFocus();
  await user.keyboard('[Space]');
  expect(details).toHaveAttribute('aria-expanded', 'true');
  expect(first).toHaveAttribute('aria-expanded', 'false');
  await user.keyboard('{Enter}');
  expect(details).toHaveAttribute('aria-expanded', 'false');
  expect(details).toHaveFocus();
  expect(network).not.toHaveBeenCalled();
});
