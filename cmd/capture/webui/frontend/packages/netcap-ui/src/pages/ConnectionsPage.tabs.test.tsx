import { afterEach, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { SWRConfig } from 'swr';
import { NetcapProvider } from '../providers/NetcapProvider';
import ConnectionsPage, { detailTabAvailable, type ConnectionSummary } from './ConnectionsPage';

vi.mock('../components/Layout', () => ({ default: ({ children }: { children: React.ReactNode }) => <div>{children}</div> }));
vi.mock('../components/FileSelectorHeader', () => ({ default: () => null }));
vi.mock('../components/DataChart', () => ({ DataChart: () => null }));
vi.mock('../components/BehaviorAssetContext', () => ({ default: ({ asset }: { asset: string }) => <div>behavior context {asset}</div> }));
vi.mock('../components/RelatedEvidence', () => ({ default: () => <div>related evidence</div> }));
vi.mock('../components/ResponsiveDataView', () => ({ default: ({ desktopTable }: { desktopTable: React.ReactNode }) => desktopTable }));
vi.mock('../contexts/CommunityIDFilterContext', () => ({ useCommunityIDFilter: () => ({ selectedCommunityIDs: new Set(), isFilterActive: false, isCommunityIDSelected: () => false, toggleCommunityID: vi.fn(), addCommunityID: vi.fn() }) }));
vi.mock('../hooks', async importOriginal => ({ ...await importOriginal<typeof import('../hooks')>(), useViewMode: () => ['table', vi.fn()], useTableKeyboardNavigation: () => ({}) }));

afterEach(() => { cleanup(); vi.restoreAllMocks(); });

const conn = {
  timestampFirst: 1_700_000_000_000_000_000, timestampLast: 1_700_000_001_000_000_000, linkProto: 'Ethernet', networkProto: 'IPv4', transportProto: 'TCP', applicationProto: '',
  srcMAC: 'aa:bb:cc:dd:ee:ff', dstMAC: '11:22:33:44:55:66', srcIP: '10.0.0.1', srcPort: '50000', dstIP: '93.184.216.34', dstPort: '443',
  totalSize: 4800, appPayloadSize: 4000, numPackets: 12, duration: 1e9, bytesClientToServer: 800, bytesServerToClient: 4000,
  numFINFlags: 1, numRSTFlags: 0, numACKFlags: 10, numSYNFlags: 2, numURGFlags: 0, numECEFlags: 0, numPSHFlags: 3, numCWRFlags: 0, numNSFlags: 0, meanWindowSize: 512,
  applications: ['TLS'], serverPortName: 'https', detectedProtocolName: 'TLS', tcpRttNanos: 0, tlsHandshakeNanos: 0, ja4lClient: '', ja4lServer: '', synTtl: 0,
  packetsClientToServer: 6, packetsServerToClient: 6, byteRatio: 0.2, packetRatio: 1, avgPacketSizeClientToServer: 133, avgPacketSizeServerToClient: 666,
  isExternal: true, isBroadcast: false, isMulticast: false, sni: 'example.org', communityId: '1:abc', observationId: 'obs-1',
} satisfies ConnectionSummary;

it('hides tabs that would be empty', () => {
  expect(detailTabAvailable({ ...conn, applications: [], dnsResolutionState: undefined }, 'applications')).toBe(false);
  expect(detailTabAvailable({ ...conn, srcIP: '', dstIP: '' }, 'hosts')).toBe(false);
  expect(detailTabAvailable({ ...conn, observationId: undefined, bytesClientToServer: 0, bytesServerToClient: 0 }, 'evidence')).toBe(false);
  expect(detailTabAvailable(conn, 'traffic')).toBe(true);
});

it('keeps actions visible above tabbed connection details, with traffic statistics at full width', async () => {
  render(<SWRConfig value={{ provider: () => new Map(), shouldRetryOnError: false }}>
    <NetcapProvider config={{ backendUrl: 'http://fixture', api: {
      getStatus: async () => ({}), getInputFiles: async () => [],
      getCaptureInventory: async (path: string) => path.startsWith('secrets') ? { credentials: [] } : { connections: [conn], totalCount: 1 },
    } as never, router: { pathname: '/connections', query: {}, isReady: true, push: vi.fn() }, Link: ({ href, children }) => <a href={href}>{children}</a> }}>
      <ConnectionsPage rowActions={() => <button>Open in Wireshark</button>} />
    </NetcapProvider>
  </SWRConfig>);
  fireEvent.click(await screen.findByRole('row', { name: /93\.184\.216\.34/ }));
  const actions = await screen.findByTestId('connection-actions');
  const tabs = screen.getByRole('tablist');
  expect(within(actions).getByRole('button', { name: 'Open in Wireshark' })).toBeVisible();
  expect(actions.compareDocumentPosition(tabs) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  expect(within(tabs).getAllByRole('tab').map(tab => tab.textContent)).toEqual(['Overview', 'Traffic', 'Applications', 'Hosts', 'Evidence']);
  // Navigation pivots live in one menu; only primary actions are buttons.
  expect(within(actions).queryByRole('button', { name: 'Client IP in Hosts' })).toBeNull();
  fireEvent.click(within(actions).getByRole('button', { name: /Go to/ }));
  expect((await screen.findAllByRole('menuitem')).map(item => item.textContent)).toEqual(['Client IP in Hosts', 'Server IP in Hosts', 'Client MAC in Devices', 'Server MAC in Devices', 'Service', 'Client behavioral history', 'Server behavioral history']);
  fireEvent.keyDown(screen.getByRole('menu'), { key: 'Escape' });

  fireEvent.click(within(tabs).getByRole('tab', { name: 'Traffic' }));
  const heading = screen.getByText('Traffic Statistics');
  const cell = heading.parentElement!;
  expect(cell.className).toMatch(/grid-xs-12/);
  expect(cell.className).not.toMatch(/grid-md-6/);
  expect(within(actions).getByRole('button', { name: 'Open in Wireshark' })).toBeVisible();

  fireEvent.click(within(tabs).getByRole('tab', { name: 'Hosts' }));
  expect(screen.getByText('behavior context 10.0.0.1')).toBeVisible();
  fireEvent.click(within(tabs).getByRole('tab', { name: 'Evidence' }));
  expect(screen.getByText('related evidence')).toBeVisible();
});
