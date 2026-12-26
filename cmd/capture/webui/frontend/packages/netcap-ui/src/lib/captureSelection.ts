const captureEndpoints = /^\/api\/(?:status$|stats$|audit-stats$|showcase-story$|files\/(?:logs|audit|extracted)|extracted-files(?:\/|$)|audit\/|timeline\/|flows\/|evidence\/|logs(?:\/|$)|menu-counts|alerts(?:\/|-|$)|chart\/|visualize\/|hosts(?:\/|-|$)|devices(?:\/|-|$)|connections(?:\/|-|$)|domains(?:\/|-|$)|services(?:\/|-|$)|software(?:\/|-|$)|http(?:\/|-|$)|fingerprints(?:\/|-|$)|certificates(?:\/|-|$)|secrets(?:\/|-|$)|auth-activity$|vulnerabilities(?:\/|-|$)|network-detection|artifact-analysis|investigation\/|behavior(?:\/|-|$)|config$|conversation|rules\/execute(?:-all)?$|rules\/offline\/(?:evaluations|execute)|yara\/scan(?:-file)?$)/;
// Server state that always describes the one active capture, whatever the selection.
const activeCaptureState = /^\/api\/(?:status|config)$/;
// Offline packs stay on the active capture; a multi selection must not send scope=.
const singleCaptureEndpoints = /^\/api\/rules\/offline\/(?:evaluations|execute)$/;

/**
 * 'single' is the active capture, 'all' every completed capture, 'set' the captures in `ids` (FileInfo.id).
 * A `sessionId` in the page URL is a single selection and overrides a stored multi one.
 */
export type CaptureScopeMode = 'single' | 'all' | 'set';
export interface CaptureScope { readonly mode: CaptureScopeMode; readonly ids: readonly string[] }

const STORAGE_KEY = 'netcap.captureScope';
const SINGLE: CaptureScope = Object.freeze({ mode: 'single', ids: Object.freeze([]) as readonly string[] });
const listeners = new Set<() => void>();
let current: CaptureScope = readStoredScope();
let revision = 0;
let snapshot = '';

function normalize(value: unknown): CaptureScope {
  if (!value || typeof value !== 'object') return SINGLE;
  const record = value as Record<string, unknown>;
  if (record.mode === 'all') return { mode: 'all', ids: [] };
  if (record.mode !== 'set' || !Array.isArray(record.ids)) return SINGLE;
  const ids = [...new Set(record.ids.filter((id): id is string => typeof id === 'string' && id !== ''))];
  return ids.length ? { mode: 'set', ids } : SINGLE;
}

function readStoredScope(): CaptureScope {
  if (typeof window === 'undefined') return SINGLE;
  for (const storage of [() => window.sessionStorage, () => window.localStorage]) {
    try {
      const raw = storage().getItem(STORAGE_KEY);
      if (raw) return normalize(JSON.parse(raw));
    } catch { /* storage unavailable or corrupt */ }
  }
  return SINGLE;
}

function notify() {
  snapshot = '';
  listeners.forEach(listener => listener());
}

export function getCaptureScope(): CaptureScope { return current; }

export function isMultiCaptureScope(scope: CaptureScope = current): boolean { return scope.mode !== 'single'; }

/**
 * Replaces the selection. Service mode persists per tab only (sessionStorage);
 * `persistLocal` also keeps it in localStorage for the desktop/local app.
 */
export function setCaptureScope(next: CaptureScope, options: { persistLocal?: boolean } = {}): void {
  const scope = normalize(next);
  const raw = JSON.stringify(scope);
  if (typeof window !== 'undefined') {
    try { window.sessionStorage.setItem(STORAGE_KEY, raw); } catch { /* storage unavailable */ }
    if (options.persistLocal) try { window.localStorage.setItem(STORAGE_KEY, raw); } catch { /* storage unavailable */ }
  }
  if (JSON.stringify(current) === raw) return;
  current = scope;
  notify();
}

/** Marks cached capture data stale, e.g. after the server switched its active capture. */
export function bumpCaptureRevision(): void {
  revision++;
  notify();
}

export function subscribeCaptureScope(listener: () => void): () => void {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}

/** Changes whenever capture-scoped data must be refetched; usable as an SWRConfig key. */
export function captureScopeKey(): string {
  if (!snapshot) snapshot = `${current.mode}:${current.ids.join(',')}:${revision}`;
  return snapshot;
}

let switching = false;
const switchingListeners = new Set<() => void>();
export function isCaptureSwitching(): boolean { return switching; }
export function setCaptureSwitching(value: boolean): void {
  if (switching === value) return;
  switching = value;
  switchingListeners.forEach(listener => listener());
}
export function subscribeCaptureSwitching(listener: () => void): () => void {
  switchingListeners.add(listener);
  return () => { switchingListeners.delete(listener); };
}

export function selectedSession(): string | null {
  return typeof window === 'undefined' ? null : new URLSearchParams(window.location.search).get('sessionId');
}

/** Notifies on history navigation; setSelectedSession dispatches one too. */
export function subscribeSelectedSession(listener: () => void): () => void {
  if (typeof window === 'undefined') return () => {};
  window.addEventListener('popstate', listener);
  return () => window.removeEventListener('popstate', listener);
}

/**
 * Adds the selected capture scope to a capture endpoint URL.
 *
 * `captureId` pins one capture (a row's own), sent as `scope=<id>`. Otherwise a
 * multi selection sends `scope=all` or one `scope=<id>` per capture, and a single
 * selection the service-mode sessionId. An explicit sessionId, inputFile or
 * non-current scope in the URL always wins, and so does a sessionId in the
 * page URL: it names the one selected capture.
 */
export function scopeCaptureURL(input: string, captureId?: string): string {
  if (typeof window === 'undefined') return input;
  let url: URL;
  try { url = new URL(input, window.location.origin); } catch { return input; }
  if (url.origin !== window.location.origin || !captureEndpoints.test(url.pathname)) return input;
  const explicitScope = url.searchParams.getAll('scope').some(scope => scope && scope !== 'current');
  const explicitCapture = url.searchParams.has('sessionId') || url.searchParams.has('inputFile');
  if (captureId) {
    if (explicitScope || explicitCapture) return input;
    url.searchParams.set('scope', captureId);
    return url.href;
  }
  if (explicitScope) return input;
  const id = selectedSession();
  if (current.mode !== 'single' && !id && !explicitCapture && !activeCaptureState.test(url.pathname) && !singleCaptureEndpoints.test(url.pathname)) {
    url.searchParams.delete('scope');
    if (current.mode === 'all') url.searchParams.set('scope', 'all');
    else current.ids.forEach(id => url.searchParams.append('scope', id));
    return url.href;
  }
  if (!id) return input;
  const explicit = url.searchParams.get('sessionId');
  if (explicit && explicit !== id) return input;
  if (!explicit && url.searchParams.has('inputFile')) return input;
  if (!explicit) url.searchParams.set('sessionId', id);
  const run = new URLSearchParams(window.location.search).get('runId');
  if (run && !url.searchParams.has('runId')) url.searchParams.set('runId', run);
  return url.href;
}

export function captureNavigation(path: string): string {
  const id = selectedSession();
  if (!id || !path.startsWith('/') || path.startsWith('//')) return path;
  const url = new URL(path, window.location.origin);
  if (!url.searchParams.has('sessionId')) url.searchParams.set('sessionId', id);
  return url.pathname + url.search + url.hash;
}

export function setSelectedSession(id: string | null) {
  if (typeof window === 'undefined' || id === selectedSession()) return;
  const url = new URL(window.location.href);
  if (id) url.searchParams.set('sessionId', id);
  else url.searchParams.delete('sessionId');
  url.searchParams.delete('runId');
  window.history.replaceState(window.history.state, '', url);
  window.dispatchEvent(new PopStateEvent('popstate', { state: window.history.state }));
}

/** A row from a multi-capture response names the captures it came from. */
export interface CaptureRef { id: string; name: string }

/** The capture a row action should be scoped to: the row's first capture, if any. */
export function rowCaptureId(row: { captures?: readonly CaptureRef[] | null } | null | undefined): string | undefined {
  return row?.captures?.[0]?.id || undefined;
}

export const OPEN_CAPTURE_SELECTOR_EVENT = 'netcap:open-capture-selector';

/** Opens the title bar capture selector, e.g. from a "Pick capture" action. */
export function openCaptureSelector(): void {
  if (typeof window !== 'undefined') window.dispatchEvent(new Event(OPEN_CAPTURE_SELECTOR_EVENT));
}
