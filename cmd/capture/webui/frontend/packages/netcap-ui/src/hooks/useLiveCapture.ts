/*
 * NETCAP - Traffic Analysis Framework
 * Copyright (c) Philipp Mieden <dreadl0ck [at] protonmail [dot] ch>
 * License: GNU General Public License v3.0
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

import { useCallback, useEffect, useRef, useState } from 'react';
import { usePresentationSWR as useSWR } from '../lib/i18n';
import type { FileInfo } from '../lib/api';
import { LIVE_FOLLOW_CAP, LIVE_REFRESH_MS, findCapture, isLiveSource, prependCapped } from '../lib/liveCapture';
import { useNetcapApi } from './useNetcapApi';

export interface ActiveLiveCapture {
  /** True while the selected capture is a running live part. */
  live: boolean;
  file?: FileInfo;
  /** SWR refreshInterval for capture data: liveInterval while live, else the fallback. */
  refreshInterval: number;
}

/** Whether the selected capture is live; shares the 'status' and 'inputFiles' SWR caches. */
export function useActiveLiveCapture(fallbackInterval = 0, liveInterval = LIVE_REFRESH_MS): ActiveLiveCapture {
  const api = useNetcapApi();
  const { data: status } = useSWR('status', () => api.getStatus());
  const active = status?.activeInputFile;
  // While live, poll the input list so the end of a part is noticed within one interval.
  const { data: inputFiles } = useSWR('inputFiles', () => api.getInputFiles(), {
    refreshInterval: (files?: FileInfo[]) => isLiveSource(findCapture(files, active)) ? LIVE_REFRESH_MS : 0,
  });
  const file = findCapture(inputFiles, active);
  const live = isLiveSource(file);
  return { live, file, refreshInterval: live ? liveInterval : fallbackInterval };
}

export type FollowState = 'idle' | 'connecting' | 'following' | 'reconnecting' | 'complete' | 'error';

export interface AuditFollowOptions {
  type: string | null | undefined;
  enabled: boolean;
  paused?: boolean;
  filter?: string;
  communityIds?: readonly string[];
  cap?: number;
}

export interface AuditFollow<T> {
  rows: T[];
  /** Records received since the view started following. */
  received: number;
  state: FollowState;
  error: string;
  clear: () => void;
}

const RECONNECT_MS = 1000;

/**
 * Follows /api/audit/{type}/follow from now, newest first. Pausing buffers nothing: a resumed
 * follow continues from the last delivered cursor, and a gap or error restarts from there.
 */
export function useAuditFollow<T = Record<string, unknown>>({ type, enabled, paused = false, filter, communityIds, cap = LIVE_FOLLOW_CAP }: AuditFollowOptions): AuditFollow<T> {
  const api = useNetcapApi();
  const [rows, setRows] = useState<T[]>([]);
  const [received, setReceived] = useState(0);
  const [state, setState] = useState<FollowState>('idle');
  const [error, setError] = useState('');
  const cursor = useRef<string | undefined>(undefined);
  const communityKey = communityIds?.join(',') ?? '';

  // A new type or filter starts a fresh view from now.
  useEffect(() => {
    cursor.current = undefined;
    setRows([]);
    setReceived(0);
    setError('');
  }, [type, filter, communityKey]);

  useEffect(() => {
    if (!enabled || paused || !type) {
      setState('idle');
      return;
    }
    let closed = false;
    let source: EventSource | undefined;
    let retry: ReturnType<typeof setTimeout> | undefined;
    let pending: T[] = [];
    let flush: ReturnType<typeof setTimeout> | undefined;
    const ids = communityKey ? communityKey.split(',') : undefined;

    const deliver = () => {
      flush = undefined;
      const batch = pending;
      pending = [];
      if (closed || !batch.length) return;
      setRows(prev => prependCapped(prev, batch, cap));
      setReceived(prev => prev + batch.length);
    };
    const connect = (reconnecting: boolean) => {
      if (closed) return;
      setState(reconnecting ? 'reconnecting' : 'connecting');
      source = api.followAuditRecords(type, { filter: filter || undefined, communityIds: ids, cursor: cursor.current });
      const retryLater = (resetCursor: boolean) => {
        source?.close();
        if (closed) return;
        if (resetCursor) cursor.current = undefined;
        setState('reconnecting');
        retry = setTimeout(() => connect(true), RECONNECT_MS);
      };
      source.addEventListener('connected', () => { if (!closed) { setState('following'); setError(''); } });
      source.addEventListener('record', event => {
        const message = event as MessageEvent<string>;
        if (message.lastEventId) cursor.current = message.lastEventId;
        try { pending.push(JSON.parse(message.data) as T); } catch { return; }
        flush ??= setTimeout(deliver, 100);
      });
      source.addEventListener('complete', () => {
        deliver();
        source?.close();
        if (!closed) setState('complete');
      });
      // The cursor no longer matches (rotated or rewritten file): continue from now.
      source.addEventListener('gap', () => retryLater(true));
      source.addEventListener('error', event => {
        const data = (event as MessageEvent<string>).data;
        if (data) {
          try { setError(String(JSON.parse(data).error ?? data)); } catch { setError(data); }
        }
        retryLater(false);
      });
    };
    connect(false);
    return () => {
      closed = true;
      if (retry) clearTimeout(retry);
      if (flush) clearTimeout(flush);
      deliver();
      source?.close();
    };
  }, [api, type, enabled, paused, filter, communityKey, cap]);

  const clear = useCallback(() => { setRows([]); setReceived(0); }, []);
  return { rows, received, state: enabled && type ? state : 'idle', error, clear };
}
