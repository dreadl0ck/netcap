import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { captureScopeKey, getCaptureScope, rowCaptureId, scopeCaptureURL, setCaptureScope, setSelectedSession, subscribeCaptureScope } from './captureSelection';
import { apiForCapture, createApi, isSingleCaptureRequired, SingleCaptureRequiredError } from './api';
import { initializeI18n, renderError } from './i18n';

const origin = window.location.origin;
const scopes = (href: string) => new URL(href).searchParams.getAll('scope');

beforeEach(() => { window.sessionStorage.clear(); window.localStorage.clear(); });
afterEach(() => {
  setCaptureScope({ mode: 'single', ids: [] });
  setSelectedSession(null);
  vi.restoreAllMocks();
});

it('leaves single-capture requests unchanged outside service mode and adds the session in it', () => {
  expect(scopeCaptureURL('/api/hosts')).toBe('/api/hosts');
  setSelectedSession('visitor-a');
  expect(new URL(scopeCaptureURL('/api/hosts')).searchParams.get('sessionId')).toBe('visitor-a');
  expect(scopes(scopeCaptureURL('/api/hosts'))).toEqual([]);
  expect(scopeCaptureURL('/api/version')).toBe('/api/version');
});

it('sends scope=all and one scope per capture for multi selections, without the session', () => {
  setCaptureScope({ mode: 'all', ids: [] });
  const all = scopeCaptureURL('/api/hosts?scope=current');
  expect(scopes(all)).toEqual(['all']);
  expect(new URL(all).searchParams.has('sessionId')).toBe(false);
  setCaptureScope({ mode: 'set', ids: ['a', 'b', 'a'] });
  expect(getCaptureScope().ids).toEqual(['a', 'b']);
  expect(scopes(scopeCaptureURL(`${origin}/api/connections?limit=5`))).toEqual(['a', 'b']);
  expect(scopes(scopeCaptureURL('/api/rules/execute'))).toEqual(['a', 'b']);
  expect(scopes(scopeCaptureURL('/api/rules/execute-all'))).toEqual(['a', 'b']);
  expect(scopeCaptureURL('/api/rules')).toBe('/api/rules');
  expect(scopeCaptureURL('/api/rules/offline/evaluations')).toBe('/api/rules/offline/evaluations');
  expect(scopeCaptureURL('/api/rules/offline/execute')).toBe('/api/rules/offline/execute');
  expect(scopeCaptureURL('/api/yara/status')).toBe('/api/yara/status');
  expect(scopeCaptureURL('/api/yara/rules')).toBe('/api/yara/rules');
  expect(scopeCaptureURL('/api/yara/rules/upload')).toBe('/api/yara/rules/upload');
  expect(scopes(scopeCaptureURL('/api/yara/scan'))).toEqual(['a', 'b']);
  expect(scopes(scopeCaptureURL('/api/yara/scan-file'))).toEqual(['a', 'b']);
  setSelectedSession('visitor-a');
  expect(new URL(scopeCaptureURL('/api/rules/offline/evaluations')).searchParams.get('sessionId')).toBe('visitor-a');
  setSelectedSession(null);
  // Server state describes the active capture whatever the selection.
  expect(scopeCaptureURL('/api/status')).toBe('/api/status');
});

it('lets a URL session override a stored multi selection', () => {
  setCaptureScope({ mode: 'all', ids: [] });
  setSelectedSession('visitor-a');
  const single = new URL(scopeCaptureURL('/api/hosts'));
  expect(single.searchParams.get('sessionId')).toBe('visitor-a');
  expect(single.searchParams.getAll('scope')).toEqual([]);
  expect(new URL(scopeCaptureURL('/api/status')).searchParams.get('sessionId')).toBe('visitor-a');
});

it('keeps an explicit capture in the URL and pins a row capture', () => {
  setCaptureScope({ mode: 'all', ids: [] });
  expect(scopeCaptureURL('/api/hosts?scope=x')).toBe('/api/hosts?scope=x');
  expect(scopeCaptureURL('/api/hosts?inputFile=%2Fa.pcap')).toBe('/api/hosts?inputFile=%2Fa.pcap');
  expect(scopeCaptureURL('/api/hosts?sessionId=s1')).toBe('/api/hosts?sessionId=s1');
  expect(scopes(scopeCaptureURL('/api/hosts/download-pcap?host=1.2.3.4', 'cap-2'))).toEqual(['cap-2']);
  expect(scopeCaptureURL('/api/hosts?inputFile=x', 'cap-2')).toBe('/api/hosts?inputFile=x');
  expect(scopeCaptureURL('https://elsewhere.example/api/hosts')).toBe('https://elsewhere.example/api/hosts');
  expect(rowCaptureId({ captures: [{ id: 'c1', name: 'one.pcap' }, { id: 'c2', name: 'two.pcap' }] })).toBe('c1');
  expect(rowCaptureId({})).toBeUndefined();
});

it('normalizes, persists per tab or locally, and notifies on change', () => {
  const listener = vi.fn();
  const unsubscribe = subscribeCaptureScope(listener);
  const before = captureScopeKey();
  setCaptureScope({ mode: 'set', ids: [] });
  expect(getCaptureScope().mode).toBe('single');
  setCaptureScope({ mode: 'set', ids: ['a'] });
  expect(captureScopeKey()).not.toBe(before);
  expect(listener).toHaveBeenCalledTimes(1);
  expect(JSON.parse(window.sessionStorage.getItem('netcap.captureScope')!)).toEqual({ mode: 'set', ids: ['a'] });
  expect(window.localStorage.getItem('netcap.captureScope')).toBeNull();
  setCaptureScope({ mode: 'all', ids: [] }, { persistLocal: true });
  expect(JSON.parse(window.localStorage.getItem('netcap.captureScope')!)).toEqual({ mode: 'all', ids: [] });
  setCaptureScope({ mode: 'all', ids: [] });
  expect(listener).toHaveBeenCalledTimes(2);
  unsubscribe();
});

it('pins API requests to one capture and surfaces single_capture_required as a typed error', async () => {
  initializeI18n({ locale: 'en' });
  setCaptureScope({ mode: 'all', ids: [] });
  const fetcher = vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(JSON.stringify({ error: 'single_capture_required', message: 'pick one' }), { status: 409, headers: { 'Content-Type': 'application/json' } }));
  const api = createApi(origin);
  const failure = await api.scanWithYara().catch(error => error);
  expect(failure).toBeInstanceOf(SingleCaptureRequiredError);
  expect(isSingleCaptureRequired(failure)).toBe(true);
  expect(failure.serverMessage).toBe('pick one');
  expect(renderError(failure)).toBe('This action works on one capture at a time. Pick one capture in the title bar.');
  expect(scopes(String(fetcher.mock.calls[0][0]))).toEqual(['all']);

  fetcher.mockResolvedValue(new Response(JSON.stringify({ hosts: [] }), { status: 200 }));
  await apiForCapture(api, 'cap-9').getCaptureInventory('hosts');
  expect(scopes(String(fetcher.mock.calls[1][0]))).toEqual(['cap-9']);
  expect(apiForCapture(api, undefined)).toBe(api);
  expect(apiForCapture(api, 'cap-9').downloadExtractedFile('a.bin')).toContain('scope=cap-9');

  fetcher.mockResolvedValue(new Response('conflict', { status: 409 }));
  await expect(api.scanWithYara()).rejects.not.toBeInstanceOf(SingleCaptureRequiredError);
});
