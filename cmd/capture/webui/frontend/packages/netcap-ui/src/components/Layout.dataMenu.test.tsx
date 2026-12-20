import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useNavigate } from 'react-router';
import { ThemeProvider, createTheme } from '@mui/material/styles';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { DATA_ROUTES, Layout, isDataPath } from './Layout';
import { ReactRouterNetcapProvider } from '../adapters/react-router';
import { initializeI18n, translate } from '../lib/i18n';

vi.mock('swr', async (original) => ({ ...await original<typeof import('swr')>(), default: () => ({ data: undefined, mutate: vi.fn() }), mutate: vi.fn() }));
afterEach(cleanup);
beforeEach(() => sessionStorage.clear());

const yara = { path: '/yara', label: 'YARA Rules', icon: null, placement: 'data-before-logs' as const };

it('treats every Data entry, including host data-* items, as a Data route', () => {
  for (const route of DATA_ROUTES) expect(isDataPath(route)).toBe(true);
  expect(isDataPath('/behavior')).toBe(true);
  expect(isDataPath('/yara', [yara])).toBe(true);
  expect(isDataPath('/yara')).toBe(false);
  expect(isDataPath('/rules')).toBe(false);
  expect(isDataPath('/hostsx')).toBe(false);
});

function Page({ path }: { path: string }) {
  const navigate = useNavigate();
  // A fresh Layout per page, exactly like the real routes.
  return <Layout title={path}><button onClick={() => navigate('/files')}>go files</button><button onClick={() => navigate('/yara')}>go yara</button><button onClick={() => navigate('/behavior')}>go behavior</button><button onClick={() => navigate('/rules')}>go rules</button><button onClick={() => navigate('/hosts')}>go hosts</button></Layout>;
}

it('keeps the Data submenu open while navigating between Data pages, each with its own Layout', () => {
  initializeI18n({ locale: 'en' });
  const paths = ['/connections', '/files', '/yara', '/behavior', '/rules', '/hosts'];
  render(<MemoryRouter initialEntries={['/connections']}>
    <ThemeProvider theme={createTheme()}><ReactRouterNetcapProvider backendUrl="" navigationItems={[yara]}>
      <Routes>{paths.map(path => <Route key={path} path={path} element={<Page key={path} path={path} />} />)}</Routes>
    </ReactRouterNetcapProvider></ThemeProvider>
  </MemoryRouter>);
  const dataToggle = () => screen.getByRole('button', { name: translate('Data'), expanded: true });
  expect(dataToggle()).toBeInTheDocument();
  for (const target of ['files', 'yara', 'behavior']) {
    fireEvent.click(screen.getByRole('button', { name: `go ${target}` }));
    expect(dataToggle()).toBeInTheDocument();
  }
  // Leaving Data keeps the last choice; collapsing there is remembered.
  fireEvent.click(screen.getByRole('button', { name: 'go rules' }));
  expect(dataToggle()).toBeInTheDocument();
  fireEvent.click(dataToggle());
  expect(screen.getByRole('button', { name: translate('Data'), expanded: false })).toBeInTheDocument();
  // Entering Data again always opens it.
  fireEvent.click(screen.getByRole('button', { name: 'go hosts' }));
  expect(dataToggle()).toBeInTheDocument();
});
