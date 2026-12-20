import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { SWRConfig } from 'swr';
import { NetcapProvider } from '../providers/NetcapProvider';
import ConnectionsPage from './ConnectionsPage';
import { initializeI18n } from '../lib/i18n';

const view = vi.hoisted(() => ({ mode: 'table' }));
vi.mock('../components/Layout', () => ({ default: ({ children }: { children: React.ReactNode }) => <div>{children}</div> }));
vi.mock('../components/DataChart', () => ({ DataChart: ({ src }: { src: string }) => <output data-testid="chart">{src}</output> }));
vi.mock('../components/ResponsiveDataView', () => ({ default: ({ desktopTable }: { desktopTable: React.ReactNode }) => desktopTable }));
vi.mock('../contexts/CommunityIDFilterContext', () => ({ useCommunityIDFilter: () => ({ selectedCommunityIDs: new Set(), isFilterActive: false, isCommunityIDSelected: () => false, toggleCommunityID: vi.fn(), addCommunityID: vi.fn() }) }));
vi.mock('../hooks', async importOriginal => ({ ...await importOriginal<typeof import('../hooks')>(), useViewMode: () => [view.mode, vi.fn()], useTableKeyboardNavigation: () => ({}) }));

beforeEach(() => { initializeI18n({ locale: 'en' }); view.mode = 'table'; });
afterEach(() => { cleanup(); vi.restoreAllMocks(); });

function mount(query: Record<string, string>) {
  const getCaptureInventory = vi.fn(async (path: string) => path.startsWith('secrets') ? { secrets: [] } : { connections: [], totalCount: 0 });
  const router = { pathname: '/connections', query, isReady: true, push: vi.fn(), replace: vi.fn() };
  render(<SWRConfig value={{ provider: () => new Map(), shouldRetryOnError: false }}>
    <NetcapProvider config={{ backendUrl: 'http://fixture', api: { getStatus: async () => ({}), getInputFiles: async () => [], getCaptureInventory } as never, router, Link: ({ href, children }) => <a href={href}>{children}</a> }}>
      <ConnectionsPage />
    </NetcapProvider>
  </SWRConfig>);
  return { getCaptureInventory, router };
}

it('applies ?country= to the request and clears it from the URL', async () => {
  const { getCaptureInventory, router } = mount({ country: 'br', search: 'tls' });
  const chip = await screen.findByTestId('connections-country-filter');
  expect(chip).toHaveTextContent('Country: Brazil');
  await waitFor(() => expect(getCaptureInventory).toHaveBeenCalledWith(expect.stringMatching(/^connections\?.*country=BR/)));
  fireEvent.click(within(chip).getByTestId('CancelIcon'));
  expect(router.replace).toHaveBeenCalledWith('/connections?search=tls');
});

it('sends no country without the parameter', async () => {
  const { getCaptureInventory } = mount({});
  await waitFor(() => expect(getCaptureInventory).toHaveBeenCalledWith(expect.stringMatching(/^connections\?/)));
  expect(getCaptureInventory.mock.calls.some(([path]) => path.includes('country'))).toBe(false);
  expect(screen.queryByTestId('connections-country-filter')).toBeNull();
});

it('filters the connection charts by the same country', async () => {
  view.mode = 'chart';
  mount({ country: 'BR' });
  const charts = await screen.findAllByTestId('chart');
  expect(charts.map(chart => new URL(chart.textContent!).searchParams.get('country'))).toEqual(['BR', 'BR', 'BR', 'BR']);
  expect(new URL(charts[1].textContent!).searchParams.get('showLegend')).toBe('false');
});
