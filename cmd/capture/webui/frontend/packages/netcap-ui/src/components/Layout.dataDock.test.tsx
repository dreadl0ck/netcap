import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router';
import { ThemeProvider, createTheme } from '@mui/material/styles';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { Layout } from './Layout';
import { ReactRouterNetcapProvider } from '../adapters/react-router';
import { initializeI18n, translate } from '../lib/i18n';

const counts = vi.hoisted(() => ({ menu: {} as Record<string, number>, alerts: 0, capture: '' }));
vi.mock('swr', async (original) => ({
  ...await original<typeof import('swr')>(),
  default: (key: unknown) => {
    const name = Array.isArray(key) ? key[0] : key;
    const data = name === 'menuCounts' ? counts.menu : name === 'status' ? { isServiceMode: false, activeInputFile: counts.capture } : name === 'alertStats' ? { groupCount: counts.alerts } : undefined;
    return { data, mutate: vi.fn() };
  },
  mutate: vi.fn(),
}));
afterEach(cleanup);
beforeEach(() => {
  sessionStorage.clear();
  counts.menu = { auditRecordsCount: 12, hostsCount: 2, connectionsCount: 1, logsCount: 0 };
  counts.alerts = 1;
  counts.capture = '/captures/a.pcap';
});

const yara = { path: '/yara', label: 'YARA Rules', icon: null, placement: 'data-before-logs' as const };

function renderAt(path: string, dataNavigation?: 'dock', geoIPAttribution?: 'host', hiddenRoutes?: string[]) {
  initializeI18n({ locale: 'en' });
  const paths = ['/', '/rules', '/records', '/hosts', '/alerts', '/yara'];
  render(<MemoryRouter initialEntries={[path]}>
    <ThemeProvider theme={createTheme()}>
      <ReactRouterNetcapProvider backendUrl="" navigationItems={[yara]} dataNavigation={dataNavigation} geoIPAttribution={geoIPAttribution} hiddenRoutes={hiddenRoutes}>
        <Routes>{paths.map(p => <Route key={p} path={p} element={<Layout title={p}><p>page {p}</p></Layout>} />)}</Routes>
      </ReactRouterNetcapProvider>
    </ThemeProvider>
  </MemoryRouter>);
}

const dock = () => screen.queryByRole('navigation', { name: translate('Data') });
const indicator = () => screen.queryByRole('button', { name: translate('Data') });
const shown = () => within(dock()!).getAllByRole('button').map(button => button.getAttribute('aria-label'));

it('moves the Data pages with results into a dock at the bottom of the page', () => {
  renderAt('/records', 'dock');
  expect(screen.queryAllByText(translate('Investigation'))).toHaveLength(0);
  // Open on Data pages, with nothing to collapse it.
  expect(indicator()).toBeNull();
  // Pages without a count, such as Explore, have results whenever the capture has records.
  expect(shown()).toEqual(['Records', 'Explore', 'Visualize', 'Hosts', 'Connections', 'Investigation evidence', 'Behavior', 'Alerts', 'YARA Rules'].map(label => translate(label)));
  fireEvent.click(within(dock()!).getByRole('button', { name: translate('Hosts') }));
  expect(screen.getByText('page /hosts')).toBeInTheDocument();
  expect(within(dock()!).getByRole('button', { name: translate('Hosts') })).toHaveAttribute('aria-current', 'page');
  expect(document.documentElement.style.getPropertyValue('--netcap-dock-inset')).toBe('76px');
});

it('names the page and its count on hover', async () => {
  renderAt('/records', 'dock');
  fireEvent.mouseOver(within(dock()!).getByRole('button', { name: translate('Records') }));
  expect(await screen.findByRole('tooltip')).toHaveTextContent(`${translate('Records')} · 12`);
});

it('shows only the indicator elsewhere, which opens the dock until a click away', async () => {
  renderAt('/rules', 'dock');
  expect(dock()).toBeNull();
  expect(document.documentElement.style.getPropertyValue('--netcap-dock-inset')).toBe('44px');
  fireEvent.click(indicator()!);
  expect(dock()).toBeInTheDocument();
  // ClickAwayListener arms itself after the opening click.
  await new Promise(resolve => setTimeout(resolve, 0));
  fireEvent.click(screen.getByText('page /rules'));
  expect(dock()).toBeNull();
  fireEvent.click(indicator()!);
  fireEvent.click(within(dock()!).getByRole('button', { name: translate('Hosts') }));
  expect(screen.getByText('page /hosts')).toBeInTheDocument();
  expect(dock()).toBeInTheDocument();
});

it('shows nothing before a capture is selected or has results', () => {
  counts.capture = '';
  renderAt('/records', 'dock');
  expect(indicator()).toBeNull();
  cleanup();
  counts.capture = '/captures/a.pcap';
  counts.menu = {};
  counts.alerts = 0;
  renderAt('/', 'dock');
  expect(indicator()).toBeNull();
  expect(document.documentElement.style.getPropertyValue('--netcap-dock-inset')).toBe('0px');
});

it('keeps the sidebar Data section without the dock option', () => {
  renderAt('/records');
  expect(screen.getAllByRole('button', { name: translate('Data'), expanded: true }).length).toBeGreaterThan(0);
  expect(dock()).toBeNull();
  expect(screen.getAllByText(translate('Devices')).length).toBeGreaterThan(0);
});

it('leaves the DB-IP attribution to a host that shows it elsewhere', () => {
  renderAt('/records');
  expect(document.querySelector('footer a[href="https://db-ip.com"]')).not.toBeNull();
  cleanup();
  renderAt('/records', 'dock', 'host');
  expect(document.querySelector('a[href="https://db-ip.com"]')).toBeNull();
});

it('drops host-hidden routes from the dock and the sidebar', () => {
  renderAt('/records', 'dock', undefined, ['/investigation-evidence', '/rulesets']);
  expect(shown()).not.toContain(translate('Investigation evidence'));
  expect(shown()).toContain(translate('Connections'));
  expect(screen.queryAllByText(translate('Rule Sets'))).toHaveLength(0);
  expect(screen.getAllByText(translate('Rules')).length).toBeGreaterThan(0);
  cleanup();
  renderAt('/records', undefined, undefined, ['/investigation-evidence']);
  expect(screen.queryAllByText(translate('Investigation evidence'))).toHaveLength(0);
});
