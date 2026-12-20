import { cleanup, render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router';
import { ThemeProvider, createTheme } from '@mui/material/styles';
import { afterEach, expect, it, vi } from 'vitest';
import { Layout, showsCaptureSelector } from './Layout';
import { ReactRouterNetcapProvider } from '../adapters/react-router';
import { initializeI18n } from '../lib/i18n';
import type { NetcapConfig } from '../providers/NetcapProvider';

const only = { id: 'id-a', name: 'only.pcap', path: '/in/only.pcap', size: 10, modifiedTime: 0, isCompleted: true };
vi.mock('swr', async (original) => ({
  ...await original<typeof import('swr')>(),
  default: (key: unknown) => ({ data: key === 'inputFiles' ? [only] : key === 'status' ? { activeInputFile: only.path } : undefined, mutate: vi.fn() }),
  mutate: vi.fn(),
}));
afterEach(cleanup);

function renderAt(path: string, captureSelector?: NetcapConfig['captureSelector']) {
  initializeI18n({ locale: 'en' });
  render(<MemoryRouter initialEntries={[path]}>
    <ThemeProvider theme={createTheme()}>
      <ReactRouterNetcapProvider backendUrl="" captureSelector={captureSelector}>
        <Routes><Route path="*" element={<Layout title="Page" headerAction={<button>Page action</button>}><p>body</p></Layout>} /></Routes>
      </ReactRouterNetcapProvider>
    </ThemeProvider>
  </MemoryRouter>);
}

it('shows the capture selector in the title bar on capture pages, even with one capture', () => {
  for (const path of ['/', '/hosts', '/rules', '/rulesets', '/pcaps']) {
    renderAt(path);
    const banner = screen.getByRole('banner');
    expect(banner).toContainElement(screen.getByTestId('capture-scope-selector'));
    expect(screen.getByTestId('capture-scope-selector')).toHaveTextContent('only.pcap');
    expect(banner).toContainElement(screen.getByRole('button', { name: 'Page action' }));
    cleanup();
  }
});

it('leaves it out of System pages and follows the host configuration', () => {
  renderAt('/config');
  expect(screen.queryByTestId('capture-scope-selector')).toBeNull();
  cleanup();
  renderAt('/hosts', false);
  expect(screen.queryByTestId('capture-scope-selector')).toBeNull();
  cleanup();
  renderAt('/hosts', { hiddenOn: ['/hosts'] });
  expect(screen.queryByTestId('capture-scope-selector')).toBeNull();
});

it('decides the routes from System placements, Settings tabs and explicit lists', () => {
  const navigationItems = [{ path: '/dbs', label: 'DBs', icon: null, placement: 'system-start' as const }, { path: '/graph', label: 'Graph', icon: null }];
  const settings = { label: 'Settings', tabs: [{ path: '/settings/capture', label: 'Capture', match: ['/bpf'] }] };
  expect(showsCaptureSelector('/graph', { navigationItems })).toBe(true);
  expect(showsCaptureSelector('/dbs', { navigationItems })).toBe(false);
  expect(showsCaptureSelector('/decoders')).toBe(false);
  expect(showsCaptureSelector('/settings/capture', { settings })).toBe(false);
  expect(showsCaptureSelector('/', { captureSelector: { routes: ['/graph'] } })).toBe(false);
  expect(showsCaptureSelector('/graph/node', { captureSelector: { routes: ['/graph'] } })).toBe(true);
  expect(showsCaptureSelector('/config', { captureSelector: { routes: 'all' } })).toBe(true);
  expect(showsCaptureSelector('/hosts', { captureSelector: { routes: 'all', hiddenOn: ['/hosts'] } })).toBe(false);
});
