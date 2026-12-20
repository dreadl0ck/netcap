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

import { useMemo, useCallback } from 'react';
import {
  Box,
  Chip,
  CircularProgress,
  FormControl,
  MenuItem,
  Select,
  Typography,
  type SelectChangeEvent,
} from '@mui/material';
import SwapHorizIcon from '@mui/icons-material/SwapHoriz';
import { formatBytes } from '../lib/api';
import type { FileInfo, StatusResponse } from '../lib/api';
import { useNetcapApi } from '../hooks/useNetcapApi';
import { usePresentationSWR as useSWR } from '../lib/i18n';
import { LIVE_REFRESH_MS, captureLabel, findCapture, formatPacketRate, isSelectableCapture, livePartsByInput } from '../lib/liveCapture';
import { translate as i18nText, useLocale as useUILocale } from "../lib/i18n";
import { translate, renderText, type MessageText } from "../lib/i18n";



// Extract sx styles to constants for performance optimization
const SELECT_SX = {
  color: 'inherit',
  '.MuiOutlinedInput-notchedOutline': {
    borderColor: 'text.secondary',
  },
  '&:hover .MuiOutlinedInput-notchedOutline': {
    borderColor: 'primary.main',
  },
  '&.Mui-focused .MuiOutlinedInput-notchedOutline': {
    borderColor: 'primary.main',
  },
  '.MuiSelect-icon': {
    color: 'inherit',
  },
  '& .MuiSelect-select': {
    display: 'flex',
    alignItems: 'center',
  },
};

const FILE_NAME_SX = {
  fontFamily: 'monospace',
  fontSize: '0.85rem',
  color: 'inherit',
  overflow: 'hidden',
  textOverflow: 'ellipsis',
  whiteSpace: 'nowrap',
  flex: 1,
  minWidth: 0,
};

const MENU_ITEM_FILE_NAME_SX = {
  fontFamily: 'monospace',
  fontSize: '0.85rem',
  flex: 1,
  overflow: 'hidden',
  textOverflow: 'ellipsis',
};

const CHIP_SX = {
  height: 20,
  fontSize: '0.7rem',
};

const LIVE_DOT_SX = { color: 'error.main', fontSize: '0.8rem', lineHeight: 1 };

function LiveLabel({ file, pps }: { file: FileInfo; pps?: number }) {
  return (
    <Box component="span" sx={{ display: 'inline-flex', alignItems: 'center', gap: 0.75, minWidth: 0 }}>
      <Box component="span" aria-hidden sx={LIVE_DOT_SX}>●</Box>
      <Box component="span" sx={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>{captureLabel(file)}</Box>
      {pps !== undefined && <Box component="span" sx={{ color: 'text.secondary', fontSize: '0.75rem', whiteSpace: 'nowrap' }}>{formatPacketRate(pps)}</Box>}
    </Box>
  );
}

export interface FileSelectorHeaderProps {
  inputFiles: FileInfo[];
  status: StatusResponse | undefined;
  switchingFile: boolean;
  onFileChange: (path: string) => Promise<void>;
  learnHint?: MessageText;
}

/**
 * Shared FileSelectorHeader component used across multiple pages
 * Provides a consistent file selection interface with optimized performance
 */
export function FileSelectorHeader({
  inputFiles,
  status,
  switchingFile,
  onFileChange,
  learnHint = translate("ui:m_451bce0dfff5c0d68499")
}: FileSelectorHeaderProps) {
  const __uiLocale = useUILocale();
  const api = useNetcapApi();
  // Finished captures plus running live parts, live first.
  const completedFiles = useMemo(() =>
    (inputFiles?.filter(isSelectableCapture) || [])
      .sort((a, b) => Number(!!b.live) - Number(!!a.live) || a.path.localeCompare(b.path)),
    [inputFiles]
  );
  const hasLive = completedFiles.some(f => f.live);
  const { data: liveListing } = useSWR(hasLive ? 'liveCaptures' : null, () => api.getLiveCaptures(), { refreshInterval: LIVE_REFRESH_MS });
  const liveParts = useMemo(() => livePartsByInput(liveListing), [liveListing]);

  // Current selected value
  const selectedValue = status?.activeInputFile || completedFiles[0]?.path || '';
  
  // Memoize selected file lookup
  const selectedFile = useMemo(() => findCapture(completedFiles, selectedValue), [completedFiles, selectedValue]);

  // Memoize change handler
  const handleChange = useCallback(async (event: SelectChangeEvent<string>) => {
    await onFileChange(event.target.value);
  }, [onFileChange]);

  // Memoize renderValue
  const renderValue = useCallback(() => (
    <Box display="flex" alignItems="center" gap={1} minWidth={0} flex={1}><Typography sx={FILE_NAME_SX}>{selectedFile?.live ? <LiveLabel file={selectedFile} pps={liveParts.get(selectedFile.path)?.pps} /> : selectedFile?.name}</Typography></Box>
  ), [selectedFile, liveParts, __uiLocale]);

  // Don't render if only one file or no file selected
  if (completedFiles.length <= 1 || !selectedFile) {
    return null;
  }

  return (
    <FormControl size="small" disabled={switchingFile} sx={{ minWidth: { xs: 200, sm: 300 }, maxWidth: { xs: '100%', sm: 400 } }}><Select data-learn={renderText(learnHint)}
        value={selectedValue}
        onChange={handleChange}
        startAdornment={switchingFile ? (
            <CircularProgress size={20} sx={{ mr: 1, color: 'inherit' }} />
          ) : (
            <SwapHorizIcon sx={{ mr: 1, color: 'inherit' }} />
          )}
        renderValue={renderValue}
        sx={SELECT_SX}>{completedFiles.map((file) => (
          <MenuItem key={file.path} value={file.path}><Box display="flex" alignItems="center" gap={1} width="100%">{selectedValue === file.path && (
                <Chip data-learn={i18nText("ui:m_cc391ae1fcfc3b8713a0")}
                  label={i18nText("ui:m_32854ec0180ee3fbf4f7")}
                  size="small"
                  color="success"
                  sx={CHIP_SX} />
              )}<Typography sx={MENU_ITEM_FILE_NAME_SX}>{file.live ? <LiveLabel file={file} pps={liveParts.get(file.path)?.pps} /> : file.name}</Typography>{!file.live && <Typography variant="caption" color="text.secondary">{formatBytes(file.size)}</Typography>}</Box></MenuItem>
        ))}</Select></FormControl>
  );
}

export default FileSelectorHeader;
