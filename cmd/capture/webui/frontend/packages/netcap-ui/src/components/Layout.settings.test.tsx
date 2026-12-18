import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router';
import { ThemeProvider, createTheme } from '@mui/material/styles';
import { afterEach, expect, it, vi } from 'vitest';
import { Layout } from './Layout';
import { ReactRouterNetcapProvider } from '../adapters/react-router';
import { initializeI18n, translate } from '../lib/i18n';

vi.mock('swr', async (original) => ({
  ...await original<typeof import('swr')>(),
  default: (key: unknown) => ({ data: key === 'version' ? { version: 'v0.16.23-0.20261211093011-846ee5233a1b' } : undefined, mutate: vi.fn() }),
  mutate: vi.fn(),
}));
afterEach(cleanup);

const settings = { label: 'Settings', tabs: [{ path: '/dbs', label: 'Databases' }, { path: '/decoders', label: 'Decoders', match: ['/dpi'] }, { path: '/config', label: 'Config' }] };

function renderAt(path: string, withSettings = true) {
  initializeI18n({ locale: 'en' });
  const paths = ['/', '/dbs', '/decoders', '/dpi', '/config'];
  render(<MemoryRouter initialEntries={[path]}>
    <ThemeProvider theme={createTheme()}>
      <ReactRouterNetcapProvider backendUrl="" settings={withSettings ? settings : undefined}
        footerVersion={withSettings ? core => <><span>App 1.7.22</span><span>Core {core}</span></> : undefined}>
        <Routes>{paths.map(p => <Route key={p} path={p} element={<Layout title={p}><p>page {p}</p></Layout>} />)}</Routes>
      </ReactRouterNetcapProvider>
    </ThemeProvider>
  </MemoryRouter>);
}

it('moves the System section behind a footer Settings button with tabs', () => {
  renderAt('/');
  expect(screen.queryAllByText(translate('System'))).toHaveLength(0);
  expect(screen.queryByRole('tablist')).toBeNull();
  expect(screen.getAllByText('App 1.7.22').length).toBeGreaterThan(0);
  expect(screen.getAllByText('Core v0.16.23').length).toBeGreaterThan(0);
  fireEvent.click(screen.getAllByRole('button', { name: 'Settings' })[0]);
  expect(screen.getByText('page /dbs')).toBeInTheDocument();
  expect(screen.getByRole('tab', { name: translate('Databases'), selected: true })).toBeInTheDocument();
  fireEvent.click(screen.getByRole('tab', { name: translate('Config') }));
  expect(screen.getByText('page /config')).toBeInTheDocument();
  expect(screen.getByRole('tab', { name: translate('Config'), selected: true })).toBeInTheDocument();
  for (const button of screen.getAllByRole('button', { name: 'Settings' })) expect(button).toHaveAttribute('aria-current', 'page');
});

it('keeps the System section without a settings configuration', () => {
  renderAt('/config', false);
  expect(screen.getAllByText(translate('System')).length).toBeGreaterThan(0);
  expect(screen.queryByRole('tablist')).toBeNull();
  expect(screen.getAllByText('v0.16.23').length).toBeGreaterThan(0);
});

it('titles every Settings tab with the settings label, and selects a tab from its match routes', () => {
  renderAt('/dpi');
  expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Settings');
  expect(screen.queryByRole('heading', { level: 1, name: '/dpi' })).toBeNull();
  expect(screen.getByRole('tab', { name: translate('Decoders'), selected: true })).toBeInTheDocument();
  cleanup();
  renderAt('/');
  expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('/');
});
