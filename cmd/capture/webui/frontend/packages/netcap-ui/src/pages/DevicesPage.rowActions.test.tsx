import { afterEach, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { SWRConfig } from 'swr';
import { NetcapProvider } from '../providers/NetcapProvider';
import DevicesPage, { type DeviceProfileSummary } from './DevicesPage';

vi.mock('../components/Layout', () => ({ default: ({ children }: { children: React.ReactNode }) => <div>{children}</div> }));
vi.mock('../components/FileSelectorHeader', () => ({ default: () => null }));
vi.mock('../components/ChartFrame', () => ({ ChartFrame: () => null }));
vi.mock('../components/BehaviorAssetContext', () => ({ default: () => null }));
vi.mock('../components/ResponsiveDataView', () => ({ default: ({ desktopTable }: { desktopTable: React.ReactNode }) => desktopTable }));
vi.mock('../contexts/CommunityIDFilterContext', () => ({ useCommunityIDFilter: () => ({ selectedCommunityIDs: new Set(), isFilterActive: false, isCommunityIDSelected: () => false, toggleCommunityID: vi.fn(), addCommunityID: vi.fn() }) }));
vi.mock('../hooks', async importOriginal => ({ ...await importOriginal<typeof import('../hooks')>(), useViewMode: () => ['table', vi.fn()], useTableKeyboardNavigation: () => ({}) }));

afterEach(() => { cleanup(); vi.restoreAllMocks(); });

const device: DeviceProfileSummary = { macAddr: '08:00:27:3a:4e:d3', deviceManufacturer: 'PCS Systemtechnik', numDeviceIPs: 1, numContacts: 0, numPackets: 10, bytes: 1000,
  timestamp: 1_700_000_000_000_000_000, applications: [], devices: [], deviceIPs: ['10.0.0.5'], contacts: [], hostnames: [], deviceTypes: [], os: '', roles: [] };

it('renders host-supplied row actions in the expanded device row', async () => {
  const action = vi.fn();
  render(<SWRConfig value={{ provider: () => new Map(), shouldRetryOnError: false }}>
    <NetcapProvider config={{ backendUrl: 'http://fixture', api: {
      getStatus: async () => ({}), getInputFiles: async () => [],
      getCaptureInventory: async () => ({ devices: [device], totalCount: 1 }),
    } as never, router: { pathname: '/devices', query: {}, isReady: true, push: vi.fn() }, Link: ({ href, children }) => <a href={href}>{children}</a> }}>
      <DevicesPage rowActions={row => <button onClick={() => action(row.macAddr)}>Open in Wireshark</button>} />
    </NetcapProvider>
  </SWRConfig>);
  fireEvent.click(await screen.findByRole('row', { name: /08:00:27:3a:4e:d3/ }));
  const actions = await screen.findByTestId('device-actions');
  fireEvent.click(within(actions).getByRole('button', { name: 'Open in Wireshark' }));
  expect(action).toHaveBeenCalledWith('08:00:27:3a:4e:d3');
});
