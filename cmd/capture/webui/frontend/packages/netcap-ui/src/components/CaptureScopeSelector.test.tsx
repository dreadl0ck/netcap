import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { act, cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { SWRConfig } from 'swr';
import { NetcapProvider } from '../providers/NetcapProvider';
import CaptureScopeSelector from './CaptureScopeSelector';
import { CaptureChips, SingleCaptureAction, SingleCaptureAlert } from './CaptureChips';
import { getCaptureScope, openCaptureSelector, setCaptureScope, setSelectedSession } from '../lib/captureSelection';
import { SingleCaptureRequiredError, type FileInfo } from '../lib/api';
import { initializeI18n } from '../lib/i18n';

const file = (id: string, name: string, extra: Partial<FileInfo> = {}): FileInfo => ({ id, name, path: `/in/${name}`, size: 1024, modifiedTime: 0, isCompleted: true, ...extra });
const a = file('id-a', 'alpha.pcap'), b = file('id-b', 'bravo.pcap'), c = file('id-c', 'charlie.pcap');

beforeEach(() => { initializeI18n({ locale: 'en' }); window.sessionStorage.clear(); window.localStorage.clear(); });
afterEach(() => { cleanup(); setCaptureScope({ mode: 'single', ids: [] }); setSelectedSession(null); vi.restoreAllMocks(); });

function mount(files: FileInfo[], api: object = {}) {
  let active = files[0]?.path ?? '';
  const setActiveDirectory = vi.fn(async (path: string) => { active = path; return { success: true, outputDir: '/out', activeInputFile: path }; });
  render(<SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}><NetcapProvider config={{ backendUrl: 'http://fixture.invalid', api: {
    getStatus: async () => ({ activeInputFile: active }), getInputFiles: async () => files, getLiveCaptures: async () => ({ captures: [], sessions: [] }), setActiveDirectory, ...api,
  } as never, router: { pathname: '/hosts', query: {}, isReady: true, push: vi.fn() }, Link: ({ children }) => <>{children}</> }}>
    <CaptureScopeSelector />
  </NetcapProvider></SWRConfig>);
  return { setActiveDirectory };
}

const trigger = () => screen.getByTestId('capture-scope-selector');

it('switches the single capture through the server and announces it', async () => {
  const { setActiveDirectory } = mount([a, b, c]);
  await waitFor(() => expect(trigger()).toHaveTextContent('alpha.pcap'));
  const changed = vi.fn();
  window.addEventListener('directory-changed', changed);
  const user = userEvent.setup();
  await user.click(trigger());
  const menu = await screen.findByRole('menu');
  expect(within(menu).getAllByRole('menuitem').map(item => item.textContent)).toEqual([
    expect.stringContaining('alpha.pcap'), expect.stringContaining('bravo.pcap'), expect.stringContaining('charlie.pcap'),
    'All captures (3)', 'Custom selection…',
  ]);
  await user.click(within(menu).getByRole('menuitem', { name: /bravo\.pcap/ }));
  await waitFor(() => expect(setActiveDirectory).toHaveBeenCalledWith('/in/bravo.pcap'));
  await waitFor(() => expect(changed).toHaveBeenCalled());
  expect(getCaptureScope().mode).toBe('single');
  window.removeEventListener('directory-changed', changed);
});

it('selects all captures without touching the server state', async () => {
  const { setActiveDirectory } = mount([a, b, c]);
  await waitFor(() => expect(trigger()).toHaveTextContent('alpha.pcap'));
  const user = userEvent.setup();
  await user.click(trigger());
  await user.click(await screen.findByRole('menuitem', { name: 'All captures (3)' }));
  expect(getCaptureScope()).toEqual({ mode: 'all', ids: [] });
  await waitFor(() => expect(trigger()).toHaveTextContent('All captures (3)'));
  expect(setActiveDirectory).not.toHaveBeenCalled();
});

it('builds a custom set with search, select all/none and an apply that needs one capture', async () => {
  mount([a, b, c]);
  await waitFor(() => expect(trigger()).toHaveTextContent('alpha.pcap'));
  const user = userEvent.setup();
  await user.click(trigger());
  await user.click(await screen.findByRole('menuitem', { name: 'Custom selection…' }));
  const dialog = await screen.findByRole('dialog', { name: 'Select captures' });
  const apply = within(dialog).getByRole('button', { name: 'Apply' });
  // Starts from the active capture.
  expect(within(dialog).getByRole('checkbox', { name: 'alpha.pcap' })).toBeChecked();
  await user.click(within(dialog).getByRole('button', { name: 'Select none' }));
  expect(apply).toBeDisabled();
  expect(within(dialog).getByText('0 of 3 selected')).toBeVisible();
  await user.type(within(dialog).getByRole('textbox', { name: 'Search captures' }), 'charl');
  expect(within(dialog).queryByRole('checkbox', { name: 'alpha.pcap' })).toBeNull();
  await user.click(within(dialog).getByRole('button', { name: 'Select all' }));
  await user.clear(within(dialog).getByRole('textbox', { name: 'Search captures' }));
  await user.click(within(dialog).getByRole('checkbox', { name: 'alpha.pcap' }));
  expect(within(dialog).getByText('2 of 3 selected')).toBeVisible();
  await user.click(apply);
  expect(getCaptureScope()).toEqual({ mode: 'set', ids: ['id-a', 'id-c'] });
  await waitFor(() => expect(trigger()).toHaveTextContent('2 captures'));
  await user.hover(trigger());
  const tip = await screen.findByRole('tooltip');
  expect(tip).toHaveTextContent('alpha.pcap');
  expect(tip).toHaveTextContent('charlie.pcap');
});

it('stays in the header with one capture and drops captures that no longer exist', async () => {
  setCaptureScope({ mode: 'set', ids: ['gone'] });
  mount([a]);
  await waitFor(() => expect(trigger()).toHaveTextContent('alpha.pcap'));
  expect(getCaptureScope().mode).toBe('single');
  expect(trigger()).toBeEnabled();
  act(() => openCaptureSelector());
  const menu = await screen.findByRole('menu');
  expect(within(menu).getByRole('menuitem', { name: 'All captures (1)' })).not.toHaveAttribute('aria-disabled');
  expect(within(menu).getByRole('menuitem', { name: 'Custom selection…' })).toHaveAttribute('aria-disabled', 'true');
});

it('combines a service visitor\'s captures when the URL names no session', async () => {
  mount([a, b], { getStatus: async () => ({ activeInputFile: '', isServiceMode: true }) });
  await waitFor(() => expect(trigger()).toHaveTextContent('All captures (2)'));
  await waitFor(() => expect(getCaptureScope()).toEqual({ mode: 'all', ids: [] }));
  expect(window.localStorage.getItem('netcap.captureScope')).toBeNull();
});

it('treats a service URL session as the single selection and drops it for all or custom', async () => {
  setCaptureScope({ mode: 'all', ids: [] });
  setSelectedSession('session-b');
  mount([a, b], { getStatus: async () => ({ activeInputFile: b.path, isServiceMode: true }) });
  await waitFor(() => expect(trigger()).toHaveTextContent('bravo.pcap'));
  await waitFor(() => expect(getCaptureScope().mode).toBe('single'));
  const user = userEvent.setup();
  await user.click(trigger());
  await user.click(await screen.findByRole('menuitem', { name: 'All captures (2)' }));
  expect(new URLSearchParams(window.location.search).has('sessionId')).toBe(false);
  await waitFor(() => expect(trigger()).toHaveTextContent('All captures (2)'));
  expect(getCaptureScope()).toEqual({ mode: 'all', ids: [] });

  setSelectedSession('session-b');
  await waitFor(() => expect(trigger()).toHaveTextContent('bravo.pcap'));
  await user.click(trigger());
  await user.click(await screen.findByRole('menuitem', { name: 'Custom selection…' }));
  const dialog = await screen.findByRole('dialog', { name: 'Select captures' });
  await user.click(within(dialog).getByRole('checkbox', { name: 'alpha.pcap' }));
  await user.click(within(dialog).getByRole('button', { name: 'Apply' }));
  expect(new URLSearchParams(window.location.search).has('sessionId')).toBe(false);
  expect(getCaptureScope()).toEqual({ mode: 'set', ids: ['id-a', 'id-b'] });
  await waitFor(() => expect(trigger()).toHaveTextContent('2 captures'));
});

it('lists row captures, gates single-capture actions and explains a 409', async () => {
  const { rerender } = render(<><CaptureChips captures={[{ id: '1', name: 'one.pcap' }, { id: '2', name: 'two.pcap' }, { id: '3', name: 'three.pcap' }]} />
    <SingleCaptureAction><button>Scan</button></SingleCaptureAction></>);
  expect(screen.getByText('one.pcap')).toBeVisible();
  expect(screen.getByText('+2')).toBeVisible();
  expect(screen.getByRole('button', { name: 'Scan' })).toBeEnabled();
  act(() => setCaptureScope({ mode: 'all', ids: [] }));
  expect(screen.getByRole('button', { name: 'Scan' })).toBeDisabled();
  const opened = vi.fn();
  window.addEventListener('netcap:open-capture-selector', opened);
  rerender(<SingleCaptureAlert error={new SingleCaptureRequiredError('pick one')} />);
  expect(screen.getByRole('alert')).toHaveTextContent('This action works on one capture at a time. Pick one capture in the title bar.');
  await userEvent.setup().click(screen.getByRole('button', { name: 'Pick capture' }));
  expect(opened).toHaveBeenCalled();
  rerender(<SingleCaptureAlert error={new Error('other')} />);
  expect(screen.queryByRole('alert')).toBeNull();
  window.removeEventListener('netcap:open-capture-selector', opened);
});
