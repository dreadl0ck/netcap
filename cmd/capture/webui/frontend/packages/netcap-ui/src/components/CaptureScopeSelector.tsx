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

import { useEffect, useMemo, useRef, useState } from 'react';
import Box from '@mui/material/Box';
import Button from '@mui/material/Button';
import Checkbox from '@mui/material/Checkbox';
import Chip from '@mui/material/Chip';
import CircularProgress from '@mui/material/CircularProgress';
import Dialog from '@mui/material/Dialog';
import DialogActions from '@mui/material/DialogActions';
import DialogContent from '@mui/material/DialogContent';
import DialogTitle from '@mui/material/DialogTitle';
import Divider from '@mui/material/Divider';
import List from '@mui/material/List';
import ListItemButton from '@mui/material/ListItemButton';
import ListItemIcon from '@mui/material/ListItemIcon';
import ListItemText from '@mui/material/ListItemText';
import Menu from '@mui/material/Menu';
import MenuItem from '@mui/material/MenuItem';
import TextField from '@mui/material/TextField';
import Tooltip from '@mui/material/Tooltip';
import Typography from '@mui/material/Typography';
import SwapHorizIcon from '@mui/icons-material/SwapHoriz';
import ArrowDropDownIcon from '@mui/icons-material/ArrowDropDown';
import LayersIcon from '@mui/icons-material/Layers';
import ChecklistIcon from '@mui/icons-material/Checklist';
import { formatBytes, type FileInfo } from '../lib/api';
import { useNetcapApi } from '../hooks/useNetcapApi';
import { useCaptureSelection } from '../hooks/useCaptureSelection';
import { OPEN_CAPTURE_SELECTOR_EVENT } from '../lib/captureSelection';
import { LIVE_REFRESH_MS, captureLabel, formatPacketRate, livePartsByInput } from '../lib/liveCapture';
import { translate as i18nText, renderText, translate, useLocale as useUILocale, usePresentationSWR as useSWR, type MessageText } from '../lib/i18n';

const TRIGGER_SX = {
  color: 'inherit',
  borderColor: 'text.secondary',
  textTransform: 'none',
  justifyContent: 'space-between',
  gap: 1,
  height: 40,
  px: 1.25,
  minWidth: { xs: 180, sm: 260 },
  maxWidth: { xs: '100%', sm: 400 },
  '&:hover': { borderColor: 'primary.main' },
  '& .MuiButton-startIcon, & .MuiButton-endIcon': { m: 0 },
};

const NAME_SX = {
  fontFamily: 'monospace',
  fontSize: '0.85rem',
  overflow: 'hidden',
  textOverflow: 'ellipsis',
  whiteSpace: 'nowrap',
  flex: 1,
  minWidth: 0,
  textAlign: 'left',
};

const CHIP_SX = { height: 20, fontSize: '0.7rem' };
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

export interface CaptureSetDialogProps {
  open: boolean;
  files: FileInfo[];
  initial: readonly string[];
  onApply: (ids: string[]) => void;
  onClose: () => void;
}

/** Checkbox list for a custom combination of captures. */
export function CaptureSetDialog({ open, files, initial, onApply, onClose }: CaptureSetDialogProps) {
  useUILocale();
  const [checked, setChecked] = useState<Set<string>>(() => new Set(initial));
  const [query, setQuery] = useState('');
  const initialRef = useRef(initial);
  initialRef.current = initial;
  // Each opening starts from the current selection.
  useEffect(() => {
    if (open) { setChecked(new Set(initialRef.current)); setQuery(''); }
  }, [open]);
  const visible = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return needle ? files.filter(file => file.name.toLowerCase().includes(needle) || file.path.toLowerCase().includes(needle)) : files;
  }, [files, query]);
  const toggle = (id: string) => setChecked(previous => {
    const next = new Set(previous);
    if (next.has(id)) next.delete(id); else next.add(id);
    return next;
  });
  const chosen = files.filter(file => checked.has(file.id)).map(file => file.id);
  return (
    <Dialog open={open} onClose={onClose} maxWidth="xs" fullWidth aria-labelledby="capture-set-dialog-title">
      <DialogTitle id="capture-set-dialog-title" sx={{ pb: 1 }}>{i18nText("ui:m_d8976b5633fd13d7d957")}</DialogTitle>
      <DialogContent sx={{ pb: 0 }}>
        <TextField size="small" fullWidth autoFocus value={query} onChange={event => setQuery(event.target.value)}
          placeholder={i18nText("ui:m_32cec343a588a422ef05")} inputProps={{ 'aria-label': i18nText("ui:m_32cec343a588a422ef05") }} sx={{ mb: 1 }} />
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 0.5 }}>
          <Button size="small" onClick={() => setChecked(previous => new Set([...previous, ...visible.map(file => file.id)]))}>{i18nText("ui:m_9694973e70d22a91c292")}</Button>
          <Button size="small" onClick={() => setChecked(new Set())}>{i18nText("ui:m_ebcc79dcbd99555d93fe")}</Button>
          <Typography variant="caption" color="text.secondary" sx={{ ml: 'auto' }}>{i18nText("ui:m_d9a3a61361c8a44c2d65", { arg0: chosen.length, arg1: files.length })}</Typography>
        </Box>
        <List dense sx={{ maxHeight: 320, overflowY: 'auto', border: 1, borderColor: 'divider', borderRadius: 1 }}>
          {visible.map(file => (
            <ListItemButton key={file.id} onClick={() => toggle(file.id)} dense>
              <ListItemIcon sx={{ minWidth: 34 }}>
                <Checkbox edge="start" size="small" checked={checked.has(file.id)} tabIndex={-1} disableRipple inputProps={{ 'aria-label': file.name }} />
              </ListItemIcon>
              <ListItemText primary={captureLabel(file)} secondary={formatBytes(file.size)}
                primaryTypographyProps={{ sx: { fontFamily: 'monospace', fontSize: '0.85rem', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' } }} />
            </ListItemButton>
          ))}
        </List>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{i18nText("ui:m_0095547326bed510a824")}</Button>
        <Button variant="contained" disabled={chosen.length === 0} onClick={() => onApply(chosen)}>{i18nText("ui:m_2ce9a2eb0b03b5c337fa")}</Button>
      </DialogActions>
    </Dialog>
  );
}

export interface CaptureScopeSelectorProps {
  learnHint?: MessageText;
}

/**
 * Title bar capture selector: one capture, all captures, or a custom set.
 * Layout renders it on every capture page; it reads and writes the shared
 * selection from useCaptureSelection().
 */
export function CaptureScopeSelector({ learnHint = translate("ui:m_451bce0dfff5c0d68499") }: CaptureScopeSelectorProps) {
  useUILocale();
  const api = useNetcapApi();
  const selection = useCaptureSelection();
  const { mode, active, files, multiFiles, selected, switching } = selection;
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  const [dialogOpen, setDialogOpen] = useState(false);

  const hasLive = files.some(file => file.live);
  const { data: liveListing } = useSWR(hasLive ? 'liveCaptures' : null, () => api.getLiveCaptures(), { refreshInterval: LIVE_REFRESH_MS });
  const liveParts = useMemo(() => livePartsByInput(liveListing), [liveListing]);

  useEffect(() => {
    const open = () => { if (triggerRef.current && files.length) setAnchor(triggerRef.current); };
    window.addEventListener(OPEN_CAPTURE_SELECTOR_EVENT, open);
    return () => window.removeEventListener(OPEN_CAPTURE_SELECTOR_EVENT, open);
  }, [files.length]);

  const choose = async (path: string) => {
    setAnchor(null);
    if (mode === 'single' && active?.path === path) return;
    try {
      await selection.select(path);
    } catch (err) {
      console.error('Failed to switch capture:', err);
      alert(i18nText("ui:m_7ab800e4d59917b1d34c"));
    }
  };

  const label = mode === 'all'
    ? i18nText("ui:m_8994a9f4ac87211b4caf", { arg0: multiFiles.length })
    : mode === 'set'
      ? selected.length === 1 ? captureLabel(selected[0]) : i18nText("ui:m_6f38232f5c44f23727b6", { arg0: selected.length })
      : active
        ? active.live ? <LiveLabel file={active} pps={liveParts.get(active.path)?.pps} /> : active.name
        : files.length ? '—' : i18nText("ui:m_f0593356bc9adc0eaa51");
  const tooltip = mode === 'set' ? selected.map(captureLabel).join('\n') : mode === 'single' && active ? active.path : '';
  const icon = switching ? <CircularProgress size={18} sx={{ color: 'inherit' }} /> : mode === 'all' ? <LayersIcon fontSize="small" /> : mode === 'set' ? <ChecklistIcon fontSize="small" /> : <SwapHorizIcon fontSize="small" />;

  return (
    <>
      <Tooltip title={tooltip ? <Box component="span" sx={{ whiteSpace: 'pre-line', fontFamily: 'monospace' }}>{tooltip}</Box> : ''}>
        <span style={{ display: 'inline-flex', maxWidth: '100%', minWidth: 0 }}>
          <Button ref={triggerRef} variant="outlined" size="small" data-testid="capture-scope-selector" data-learn={renderText(learnHint)}
            aria-haspopup="menu" aria-expanded={anchor ? true : undefined} disabled={switching || files.length === 0}
            startIcon={icon} endIcon={<ArrowDropDownIcon />} onClick={event => setAnchor(event.currentTarget)} sx={TRIGGER_SX}>
            <Box component="span" sx={NAME_SX}>{label}</Box>
          </Button>
        </span>
      </Tooltip>
      <Menu anchorEl={anchor} open={!!anchor} onClose={() => setAnchor(null)} slotProps={{ paper: { sx: { maxHeight: 440, minWidth: 280, maxWidth: 480 } } }}>
        {files.map(file => {
          const current = mode === 'single' && active?.path === file.path;
          return (
            <MenuItem key={file.path} selected={current} onClick={() => { void choose(file.path); }}>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, width: '100%', minWidth: 0 }}>
                {current && <Chip data-learn={i18nText("ui:m_cc391ae1fcfc3b8713a0")} label={i18nText("ui:m_32854ec0180ee3fbf4f7")} size="small" color="success" sx={CHIP_SX} />}
                <Typography sx={NAME_SX}>{file.live ? <LiveLabel file={file} pps={liveParts.get(file.path)?.pps} /> : file.name}</Typography>
                {!file.live && <Typography variant="caption" color="text.secondary">{formatBytes(file.size)}</Typography>}
              </Box>
            </MenuItem>
          );
        })}
        <Divider />
        <MenuItem selected={mode === 'all'} disabled={multiFiles.length === 0} onClick={() => { setAnchor(null); selection.selectAll(); }}>
          <ListItemIcon><LayersIcon fontSize="small" /></ListItemIcon>
          <ListItemText>{i18nText("ui:m_8994a9f4ac87211b4caf", { arg0: multiFiles.length })}</ListItemText>
        </MenuItem>
        <MenuItem selected={mode === 'set'} disabled={multiFiles.length < 2} onClick={() => { setAnchor(null); setDialogOpen(true); }}>
          <ListItemIcon><ChecklistIcon fontSize="small" /></ListItemIcon>
          <ListItemText>{i18nText("ui:m_cd90dd5231e2d5f29441")}</ListItemText>
        </MenuItem>
      </Menu>
      <CaptureSetDialog open={dialogOpen} files={multiFiles} initial={mode === 'set' ? selection.ids : selected.map(file => file.id)}
        onClose={() => setDialogOpen(false)} onApply={ids => { setDialogOpen(false); selection.selectSet(ids); }} />
    </>
  );
}

export default CaptureScopeSelector;
