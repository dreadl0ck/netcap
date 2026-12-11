import { afterEach, expect, it, vi } from 'vitest';
import { act, cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { SWRConfig } from 'swr';
import { NetcapProvider } from '../providers/NetcapProvider';
import { CommunityIDFilterProvider } from '../contexts/CommunityIDFilterContext';
import FileSelectorHeader from './FileSelectorHeader';
import LiveRecordFeed from './LiveRecordFeed';
import RecordsPage from '../pages/RecordsPage';
import type { FileInfo, StatusResponse } from '../lib/api';
import { captureLabel, findCapture, formatPacketRate, isSelectableCapture, liveCoverageText, livePartsByInput, liveStopId, prependCapped } from '../lib/liveCapture';

vi.mock('./Layout', async importOriginal => ({ ...(await importOriginal<object>()), default: ({ children }: { children: React.ReactNode }) => <>{children}</> }));
afterEach(() => { cleanup(); vi.useRealTimers(); });

class FakeSource {
  static opened: FakeSource[] = [];
  listeners = new Map<string, ((event: MessageEvent) => void)[]>();
  closed = false;
  constructor(public type: string, public options: { cursor?: string; filter?: string }) { FakeSource.opened.push(this); }
  addEventListener(type: string, fn: (event: MessageEvent) => void) { this.listeners.set(type, [...(this.listeners.get(type) ?? []), fn]); }
  close() { this.closed = true; }
  emit(type: string, data?: unknown, id = '') {
    const event = new MessageEvent(type, { data: data === undefined ? undefined : JSON.stringify(data), lastEventId: id });
    this.listeners.get(type)?.forEach(fn => fn(event));
  }
}

const live: FileInfo = { id: 'p2', name: 'Live en0 · part 2', path: '/out/live/part-0002/live.pcapng', size: 0, modifiedTime: 0, isCompleted: false,
  live: true, sourceKind: 'live-retained-segments', captureInterface: 'en0', liveSession: 'sess', livePart: 2 };
const done: FileInfo = { id: 'a', name: 'a.pcap', path: '/in/a.pcap', size: 2048, modifiedTime: 0, isCompleted: true };

function mount(node: React.ReactNode, api: object = {}) {
  return render(<SWRConfig value={{ provider: () => new Map(), shouldRetryOnError: false, dedupingInterval: 0 }}><NetcapProvider config={{ backendUrl: 'http://fixture.invalid', api: {
    getStatus: async () => ({}), getInputFiles: async () => [], getLiveCaptures: async () => ({ captures: [], sessions: [] }), ...api,
  } as never, router: { pathname: '/records', query: {}, isReady: true, push: vi.fn() }, Link: ({ children }) => <>{children}</> }}><CommunityIDFilterProvider>{node}</CommunityIDFilterProvider></NetcapProvider></SWRConfig>);
}

it('labels, rates and identifies live sources', () => {
  expect(captureLabel(live)).toBe('Live en0 · part 2');
  expect(captureLabel({ ...live, livePart: undefined })).toBe('Live en0');
  expect(captureLabel(done)).toBe('a.pcap');
  expect(formatPacketRate(1234)).toBe('1.2K pkt/s');
  expect(formatPacketRate(12.4)).toBe('12 pkt/s');
  expect(isSelectableCapture(live) && isSelectableCapture(done) && !isSelectableCapture({ isCompleted: false })).toBe(true);
  expect(findCapture([done, live], 'part-0002/live.pcapng')).toBe(live);
  expect(findCapture({} as never, live.path)).toBeUndefined();
  expect(liveStopId(live)).toBe('sess');
  expect(liveStopId({ id: 'bounded' })).toBe('bounded');
  expect(liveCoverageText({ warning: 'coverage', coverage: 'kernel drops' })).toBe('Partial coverage: kernel drops');
  expect(liveCoverageText({ warning: 'coverage' })).toBe('Partial coverage: packets were dropped.');
  expect(liveCoverageText({})).toBe('');
  const parts = livePartsByInput({ captures: [{ session_id: 'b', interface: 'en1', inputFile: '/b', completed: false, stopping: false }],
    sessions: [{ session_id: 'sess', interface: 'en0', continuous: true, stopping: false, completed: false, parts: [{ session_id: 'p2', interface: 'en0', inputFile: live.path, completed: false, stopping: false, pps: 5 }] }] });
  expect([...parts.keys()]).toEqual(['/b', live.path]);
  expect(prependCapped([3, 2, 1], [4, 5, 6], 4)).toEqual([6, 5, 4, 3]);
});

it('lists a running live part with its packet rate and selects it', async () => {
  const onFileChange = vi.fn(async () => {});
  mount(<FileSelectorHeader inputFiles={[done, live]} status={{ activeInputFile: done.path } as StatusResponse} switchingFile={false} onFileChange={onFileChange} />, {
    getLiveCaptures: async () => ({ sessions: [{ session_id: 'sess', interface: 'en0', continuous: true, stopping: false, completed: false, parts: [{ session_id: 'p2', interface: 'en0', inputFile: live.path, completed: false, stopping: false, pps: 1234 }] }] }),
  });
  const user = userEvent.setup();
  await user.click(screen.getByRole('combobox'));
  const option = await screen.findByRole('option', { name: /Live en0 · part 2/ });
  await waitFor(() => expect(within(option).getByText('1.2K pkt/s')).toBeVisible());
  await user.click(option);
  expect(onFileChange).toHaveBeenCalledWith(live.path);
});

it('does not switch away from a selected live source', async () => {
  const setActiveDirectory = vi.fn(async () => ({ success: true, outputDir: '', activeInputFile: '' }));
  mount(<RecordsPage />, {
    getStatus: async () => ({ activeInputFile: live.path }), getInputFiles: async () => [done, live], getAuditFiles: async () => [], setActiveDirectory,
  });
  await screen.findByText(/No audit records/i).catch(() => undefined);
  await act(async () => { await new Promise(resolve => setTimeout(resolve, 50)); });
  expect(setActiveDirectory).not.toHaveBeenCalled();
});

it('follows new records newest first, pauses, and reconnects from the right cursor', async () => {
  FakeSource.opened = [];
  const followAuditRecords = vi.fn((type: string, options: { cursor?: string }) => new FakeSource(type, options));
  const onEnabledChange = vi.fn();
  mount(<LiveRecordFeed type="DNS" enabled onEnabledChange={onEnabledChange} filter="DstPort == 53" />, { followAuditRecords });
  await waitFor(() => expect(FakeSource.opened).toHaveLength(1));
  const first = FakeSource.opened[0];
  expect(followAuditRecords).toHaveBeenCalledWith('DNS', expect.objectContaining({ filter: 'DstPort == 53', cursor: undefined }));
  act(() => { first.emit('connected', { type: 'DNS' }); first.emit('record', { ID: 1 }, 'g:10:1'); first.emit('record', { ID: 2 }, 'g:10:2'); });
  expect(await screen.findByText('2 new records')).toBeVisible();
  const rows = screen.getByTestId('live-record-feed').querySelectorAll('pre');
  expect(rows[0].textContent).toContain('2');
  expect(rows[1].textContent).toContain('1');

  // A dropped connection resumes after the last delivered record.
  vi.useFakeTimers();
  act(() => first.emit('error'));
  expect(first.closed).toBe(true);
  await act(async () => { vi.advanceTimersByTime(1100); });
  expect(FakeSource.opened).toHaveLength(2);
  expect(FakeSource.opened[1].options.cursor).toBe('g:10:2');

  // A gap means the cursor no longer applies: restart from now.
  act(() => FakeSource.opened[1].emit('gap', { error: 'rotated' }));
  await act(async () => { vi.advanceTimersByTime(1100); });
  expect(FakeSource.opened[2].options.cursor).toBeUndefined();
  vi.useRealTimers();

  const user = userEvent.setup();
  await user.click(screen.getByRole('button', { name: 'Pause' }));
  expect(FakeSource.opened[2].closed).toBe(true);
  expect(screen.getByRole('status')).toHaveTextContent('Paused');
  await user.click(screen.getByRole('switch', { name: 'Live' }));
  expect(onEnabledChange).toHaveBeenCalledWith(false);
});
