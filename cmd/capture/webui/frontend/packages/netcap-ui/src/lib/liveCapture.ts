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

import type { FileInfo, LiveCaptureListing, LiveCapturePart, LiveCounters } from './api';
import { formatNumber, translate } from './i18n';

/** Poll interval for data views while the selected capture is live. */
export const LIVE_REFRESH_MS = 2000;
/** Poll interval for heavier inventory pages (connections, hosts, ...) while live. */
export const LIVE_DATA_REFRESH_MS = 3000;
/** Followed rows kept in memory per view. */
export const LIVE_FOLLOW_CAP = 2000;

export function isLiveSource(file: Pick<FileInfo, 'live'> | null | undefined): boolean {
  return file?.live === true;
}

/** Captures a user can open: finished analyses and running live parts. */
export function isSelectableCapture(file: Pick<FileInfo, 'isCompleted' | 'live'>): boolean {
  return file.isCompleted || file.live === true;
}

/** The input-file entry matching a status activeInputFile (path, name or path suffix). */
export function findCapture<T extends Pick<FileInfo, 'path' | 'name'>>(files: readonly T[] | undefined, active: string | undefined): T | undefined {
  // Tolerate a malformed listing: this runs in Layout on every page.
  if (!Array.isArray(files) || !active) return undefined;
  return files.find(f => f.path === active || f.name === active || f.path.endsWith('/' + active));
}

/** Localized "Live en0 · part 3"; the server's English name is the fallback for other sources. */
export function captureLabel(file: Pick<FileInfo, 'name' | 'sourceKind' | 'captureInterface' | 'livePart'>): string {
  if (file.sourceKind !== 'live-retained-segments' || !file.captureInterface) return file.name;
  return file.livePart
    ? translate("ui:m_0c3644c9da53aa0351c2", { arg0: file.captureInterface, arg1: file.livePart })
    : translate("ui:m_888fbbff9776d945706b", { arg0: file.captureInterface });
}

/** "1.2k pkt/s" */
export function formatPacketRate(pps: number | undefined): string {
  const value = Math.max(0, pps ?? 0);
  const compact = formatNumber(value, value >= 1000 ? { notation: 'compact', maximumFractionDigits: 1 } : { maximumFractionDigits: 0 });
  return translate("ui:m_0eae399b32533d9cad82", { arg0: compact });
}

/** Coverage warning for a live part or counters, or '' when complete. */
export function liveCoverageText(source: Pick<LiveCounters, 'warning' | 'coverage'> | Pick<LiveCapturePart, 'warning' | 'coverage'> | undefined): string {
  if (!source || (!source.warning && !source.coverage)) return '';
  return source.coverage ? translate("ui:m_e3f716272b73d2bfa2ed", { arg0: source.coverage }) : translate("ui:m_bc57ba3fd2a8273172ce");
}

/** Every listed part, bounded captures and continuous session parts alike, keyed by input file. */
export function livePartsByInput(listing: LiveCaptureListing | undefined): Map<string, LiveCapturePart> {
  const parts = new Map<string, LiveCapturePart>();
  for (const part of listing?.captures ?? []) parts.set(part.inputFile, part);
  for (const session of listing?.sessions ?? []) for (const part of session.parts ?? []) parts.set(part.inputFile, part);
  return parts;
}

/** The id /api/stop-capture accepts for a live input: its continuous session, else its own capture. */
export function liveStopId(file: Pick<FileInfo, 'liveSession' | 'id'>): string {
  return file.liveSession || file.id;
}

/** Prepends newest-first rows and keeps at most cap entries. */
export function prependCapped<T>(rows: readonly T[], incoming: readonly T[], cap = LIVE_FOLLOW_CAP): T[] {
  if (!incoming.length) return rows as T[];
  return [...[...incoming].reverse(), ...rows].slice(0, cap);
}
