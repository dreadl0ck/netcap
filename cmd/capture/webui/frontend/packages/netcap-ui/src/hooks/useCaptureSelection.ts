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

import { useCallback, useEffect, useMemo, useSyncExternalStore } from 'react';
import { useSWRConfig } from 'swr';
import type { FileInfo } from '../lib/api';
import { usePresentationSWR as useSWR } from '../lib/i18n';
import { findCapture, isSelectableCapture } from '../lib/liveCapture';
import {
  bumpCaptureRevision, captureScopeKey, getCaptureScope, isCaptureSwitching, selectedSession, setCaptureScope, setCaptureSwitching,
  setSelectedSession, subscribeCaptureScope, subscribeCaptureSwitching, subscribeSelectedSession, type CaptureScopeMode,
} from '../lib/captureSelection';
import { useNetcapApi } from './useNetcapApi';

export interface CaptureSelection {
  /** 'single': the active capture; 'all': every completed capture; 'set': the captures in `ids`. */
  mode: CaptureScopeMode;
  /** Selected capture ids (FileInfo.id) in 'set' mode, otherwise empty. */
  ids: string[];
  /** True for 'all' and 'set'. */
  isMulti: boolean;
  /** The server's active capture, which 'single' mode shows. */
  active: FileInfo | null;
  /** Captures that can be selected on their own: completed and running live, live first. */
  files: FileInfo[];
  /** Completed captures that 'all' and 'set' combine. */
  multiFiles: FileInfo[];
  /** The captures the current selection covers. */
  selected: FileInfo[];
  /** A single-capture switch is in flight. */
  switching: boolean;
  serviceMode: boolean;
  /** Makes `path` the active capture (server-wide in local mode) and selects it alone. */
  select: (path: string) => Promise<void>;
  selectAll: () => void;
  /** Selects the given capture ids; an empty list falls back to the active capture. */
  selectSet: (ids: string[]) => void;
}

/** True when a capture can be part of an 'all' or 'set' selection. */
export function isMultiSelectableCapture(file: Pick<FileInfo, 'isCompleted' | 'live'>): boolean {
  return file.isCompleted && !file.live;
}

/**
 * The capture selection shared by the title bar selector and every page.
 * Shares the 'status' and 'inputFiles' SWR caches with the rest of the UI.
 */
export function useCaptureSelection(): CaptureSelection {
  const api = useNetcapApi();
  const { mutate } = useSWRConfig();
  useSyncExternalStore(subscribeCaptureScope, captureScopeKey, captureScopeKey);
  const switching = useSyncExternalStore(subscribeCaptureSwitching, isCaptureSwitching, isCaptureSwitching);
  const scope = getCaptureScope();
  const { data: status } = useSWR('status', () => api.getStatus());
  const { data: inputFiles } = useSWR('inputFiles', () => api.getInputFiles());
  const serviceMode = !!status?.isServiceMode;

  const files = useMemo(() => (Array.isArray(inputFiles) ? inputFiles : [])
    .filter(isSelectableCapture)
    .sort((a, b) => Number(!!b.live) - Number(!!a.live) || a.path.localeCompare(b.path)), [inputFiles]);
  const multiFiles = useMemo(() => files.filter(isMultiSelectableCapture), [files]);
  const known = Array.isArray(inputFiles);
  const ids = useMemo(() => scope.mode !== 'set' ? []
    : known ? scope.ids.filter(id => multiFiles.some(file => file.id === id)) : [...scope.ids], [scope, known, multiFiles]);
  const urlSession = useSyncExternalStore(subscribeSelectedSession, selectedSession, () => null);
  const stored: CaptureScopeMode = scope.mode === 'set' && ids.length === 0 ? 'single' : scope.mode;
  // A URL session is the one selected capture. Without one, service mode has
  // no single capture to show, so the visitor's captures are combined.
  const mode: CaptureScopeMode = urlSession ? 'single'
    : serviceMode && stored === 'single' && multiFiles.length > 0 ? 'all' : stored;

  // Drop captures that no longer exist so requests stop naming them.
  useEffect(() => {
    if (known && scope.mode === 'set' && ids.length !== scope.ids.length) setCaptureScope({ mode: ids.length ? 'set' : 'single', ids }, { persistLocal: !serviceMode });
  }, [known, scope, ids, serviceMode]);

  // Store what the service-mode selection resolved to, so a later page without
  // a URL session keeps it instead of picking a capture.
  useEffect(() => {
    if (!serviceMode || mode === scope.mode) return;
    if (mode === 'single' || mode === 'all') setCaptureScope({ mode, ids: [] });
  }, [serviceMode, mode, scope]);

  const active = findCapture(files, status?.activeInputFile) ?? null;
  const selected = mode === 'all' ? multiFiles : mode === 'set' ? multiFiles.filter(file => ids.includes(file.id)) : active ? [active] : [];

  const select = useCallback(async (path: string) => {
    setCaptureSwitching(true);
    try {
      const result = await api.setActiveDirectory(path);
      setCaptureScope({ mode: 'single', ids: [] }, { persistLocal: !serviceMode });
      await mutate('status');
      window.dispatchEvent(new CustomEvent('directory-changed', { detail: result }));
      // Cached capture data belongs to the previous capture.
      bumpCaptureRevision();
    } finally {
      setCaptureSwitching(false);
    }
  }, [api, mutate, serviceMode]);

  // A multi selection drops the URL session, which would otherwise win.
  const selectAll = useCallback(() => {
    setCaptureScope({ mode: 'all', ids: [] }, { persistLocal: !serviceMode });
    setSelectedSession(null);
  }, [serviceMode]);
  const selectSet = useCallback((next: string[]) => {
    setCaptureScope({ mode: next.length ? 'set' : 'single', ids: next }, { persistLocal: !serviceMode });
    if (next.length) setSelectedSession(null);
  }, [serviceMode]);

  return { mode, ids, isMulti: mode !== 'single', active, files, multiFiles, selected, switching, serviceMode, select, selectAll, selectSet };
}

export default useCaptureSelection;
