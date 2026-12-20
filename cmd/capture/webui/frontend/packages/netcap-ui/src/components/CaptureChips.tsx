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

import { cloneElement, isValidElement, useSyncExternalStore, type ReactElement } from 'react';
import Alert from '@mui/material/Alert';
import Box from '@mui/material/Box';
import Button from '@mui/material/Button';
import Chip from '@mui/material/Chip';
import TableCell, { type TableCellProps } from '@mui/material/TableCell';
import Tooltip from '@mui/material/Tooltip';
import { isSingleCaptureRequired } from '../lib/api';
import { captureScopeKey, getCaptureScope, isMultiCaptureScope, openCaptureSelector, subscribeCaptureScope, type CaptureRef } from '../lib/captureSelection';
import { renderError, translate as i18nText, useLocale as useUILocale } from '../lib/i18n';

const CHIP_SX = { height: 20, maxWidth: 160, fontSize: '0.7rem', fontFamily: 'monospace' };

/** True while several captures are selected; rerenders when the selection changes. */
export function useMultiCapture(): boolean {
  useSyncExternalStore(subscribeCaptureScope, captureScopeKey, captureScopeKey);
  return isMultiCaptureScope(getCaptureScope());
}

export interface CaptureChipsProps {
  captures?: readonly CaptureRef[] | null;
  /** Chips shown before the "+N" chip. */
  max?: number;
}

/** The captures a multi-capture row came from: the first names, then "+N" with all names on hover. */
export function CaptureChips({ captures, max = 1 }: CaptureChipsProps) {
  const list = captures ?? [];
  if (list.length === 0) return null;
  const rest = list.length - max;
  return (
    <Box data-testid="capture-chips" sx={{ display: 'flex', gap: 0.5, alignItems: 'center', minWidth: 0 }}>
      {list.slice(0, max).map(capture => <Chip key={capture.id} label={capture.name} title={capture.name} size="small" variant="outlined" sx={CHIP_SX} />)}
      {rest > 0 && (
        <Tooltip title={<Box component="span" sx={{ whiteSpace: 'pre-line', fontFamily: 'monospace' }}>{list.map(capture => capture.name).join('\n')}</Box>}>
          <Chip label={`+${rest}`} size="small" sx={{ height: 20, fontSize: '0.7rem' }} />
        </Tooltip>
      )}
    </Box>
  );
}

/** "Capture" header cell, rendered only while several captures are selected. */
export function CaptureHeaderCell(props: TableCellProps) {
  useUILocale();
  return useMultiCapture() ? <TableCell {...props}>{i18nText("ui:m_45baad4cf1bcf25af795")}</TableCell> : null;
}

/** Row cell listing the row's captures, rendered only while several captures are selected. */
export function CaptureCell({ captures, ...props }: TableCellProps & { captures?: readonly CaptureRef[] | null }) {
  return useMultiCapture() ? <TableCell {...props}><CaptureChips captures={captures} /></TableCell> : null;
}

/**
 * Disables an action that works on one capture while several are selected,
 * and explains why on hover.
 */
export function SingleCaptureAction({ children }: { children: ReactElement<{ disabled?: boolean }> }) {
  useUILocale();
  const multi = useMultiCapture();
  if (!multi || !isValidElement(children)) return children;
  return (
    <Tooltip title={i18nText("ui:m_f9d809ff87f82ceec27e")}>
      <span style={{ display: 'inline-flex' }}>{cloneElement(children, { disabled: true })}</span>
    </Tooltip>
  );
}

/** Shows a 409 single_capture_required error with a shortcut to the title bar selector; other errors render nothing. */
export function SingleCaptureAlert({ error, onClose }: { error: unknown; onClose?: () => void }) {
  useUILocale();
  if (!isSingleCaptureRequired(error)) return null;
  return (
    <Alert severity="info" onClose={onClose} sx={{ mb: 2 }}
      action={<Button color="inherit" size="small" onClick={openCaptureSelector}>{i18nText("ui:m_50dd1f28b3f19f0518e7")}</Button>}>
      {renderError(error)}
    </Alert>
  );
}

export default CaptureChips;
