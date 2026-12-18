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

import React, { useId, useState, type ReactNode } from 'react';
import Box from '@mui/material/Box';
import ButtonBase from '@mui/material/ButtonBase';
import Chip from '@mui/material/Chip';
import Collapse from '@mui/material/Collapse';
import IconButton from '@mui/material/IconButton';
import Stack from '@mui/material/Stack';
import Tooltip from '@mui/material/Tooltip';
import Typography from '@mui/material/Typography';
import type { SxProps, Theme } from '@mui/material/styles';
import ContentCopyIcon from '@mui/icons-material/ContentCopy';
import ExpandMoreIcon from '@mui/icons-material/ExpandMore';
import InfoOutlinedIcon from '@mui/icons-material/InfoOutlined';
import { translate as i18nText, getLocale as getUILocale, useLocale as useUILocale } from '../lib/i18n';

export interface DetailField {
  label: ReactNode;
  /** Empty values (null, undefined, '', empty array) are skipped. */
  value: ReactNode;
  /** Monospace value, for addresses, hashes and identifiers. */
  mono?: boolean;
  /** Text copied by the copy button; omit for no button. */
  copy?: string;
  /** Spans the full grid width, for long values such as URLs. */
  wide?: boolean;
}

const isEmpty = (value: ReactNode) => value === null || value === undefined || value === false || value === '' || (Array.isArray(value) && value.length === 0);

export function CopyButton({ text }: { text: string }) {
  const __uiLocale = useUILocale();
  const [copied, setCopied] = useState(false);
  return <Tooltip title={copied ? i18nText('common.copied') : i18nText('common.copy')}>
    <IconButton size="small" aria-label={i18nText('common.copy')} sx={{ p: 0.25, ml: 0.5 }} onClick={event => {
      event.stopPropagation();
      void navigator.clipboard?.writeText(text).then(() => { setCopied(true); setTimeout(() => setCopied(false), 1500); });
    }}><ContentCopyIcon sx={{ fontSize: 14 }} /></IconButton>
  </Tooltip>;
}

/** Key/value definition list in 1-3 responsive columns. */
export function DetailGrid({ fields, columns = 3, sx }: { fields: DetailField[]; columns?: 1 | 2 | 3; sx?: SxProps<Theme> }) {
  const visible = fields.filter(field => !isEmpty(field.value));
  if (visible.length === 0) return null;
  return <Box component="dl" sx={[{
    display: 'grid', m: 0, columnGap: 3, rowGap: 1.25,
    gridTemplateColumns: { xs: '1fr', sm: columns > 1 ? 'repeat(2, minmax(0, 1fr))' : '1fr', lg: `repeat(${columns}, minmax(0, 1fr))` },
  }, ...(Array.isArray(sx) ? sx : [sx])]}>{visible.map((field, index) => <Box key={index} sx={{ minWidth: 0, ...(field.wide ? { gridColumn: '1 / -1' } : {}) }}>
    <Typography component="dt" variant="caption" color="text.secondary" sx={{ display: 'block', lineHeight: 1.4 }}>{field.label}</Typography>
    <Typography component="dd" variant="body2" sx={{ m: 0, display: 'flex', alignItems: 'center', minWidth: 0, overflowWrap: 'anywhere', ...(field.mono ? { fontFamily: 'monospace', fontSize: '0.8125rem' } : {}) }}>
      <Box component="span" sx={{ minWidth: 0 }}>{typeof field.value === 'number' ? field.value.toLocaleString(getUILocale()) : field.value}</Box>{field.copy && <CopyButton text={field.copy} />}
    </Typography>
  </Box>)}</Box>;
}

/** Collapsible group, closed by default. Content mounts only when opened. */
export function DetailSection({ title, count, defaultOpen = false, children, info, sx }: { title: ReactNode; count?: number; defaultOpen?: boolean; children: ReactNode; info?: ReactNode; sx?: SxProps<Theme> }) {
  const __uiLocale = useUILocale();
  const [open, setOpen] = useState(defaultOpen);
  const id = useId();
  return <Box sx={[{ borderTop: 1, borderColor: 'divider' }, ...(Array.isArray(sx) ? sx : [sx])]}>
    <Stack direction="row" alignItems="center">
      <ButtonBase aria-expanded={open} aria-controls={id} onClick={() => setOpen(!open)}
        sx={{ flex: 1, justifyContent: 'flex-start', gap: 1, py: 0.75, px: 0.5, borderRadius: 1, textAlign: 'left', '&:hover': { bgcolor: 'action.hover' }, '&.Mui-focusVisible': { outline: '2px solid', outlineColor: 'primary.main' } }}>
        <ExpandMoreIcon fontSize="small" sx={{ transition: 'transform 150ms', transform: open ? 'rotate(0deg)' : 'rotate(-90deg)', color: 'text.secondary' }} />
        <Typography variant="subtitle2" component="span">{title}</Typography>
        {count !== undefined && <Chip size="small" label={count.toLocaleString(getUILocale())} sx={{ height: 18, fontSize: '0.7rem' }} />}
      </ButtonBase>
      {info && <InfoTip title={info} />}
    </Stack>
    <Collapse in={open} unmountOnExit><Box id={id} role="region" sx={{ pt: 0.5, pb: 1.5, px: 0.5 }}>{children}</Box></Collapse>
  </Box>;
}

/** Secondary data behind one "More details" disclosure. */
export function MoreDetails({ children, title }: { children: ReactNode; title?: ReactNode }) {
  const __uiLocale = useUILocale();
  return <DetailSection title={title ?? i18nText("ui:m_2f83a7c51bf8bb16447b")}>{children}</DetailSection>;
}

/** Caveat text kept out of the layout: an (i) icon with a tooltip. */
export function InfoTip({ title, label }: { title: ReactNode; label?: string }) {
  const __uiLocale = useUILocale();
  return <Tooltip title={title}><IconButton size="small" aria-label={label ?? (typeof title === 'string' ? title : i18nText("ui:m_0e07624e3854b301c0e2"))} sx={{ p: 0.25 }}><InfoOutlinedIcon sx={{ fontSize: 16 }} color="action" /></IconButton></Tooltip>;
}

export interface RecordDetailProps {
  /** Key facts shown as chips above the grid. */
  chips?: ReactNode;
  /** Primary actions, right-aligned in the header. */
  actions?: ReactNode;
  fields?: DetailField[];
  columns?: 1 | 2 | 3;
  /** Sections and other content below the grid. */
  children?: ReactNode;
  sx?: SxProps<Theme>;
}

/** Detail view layout: key facts, a key/value grid, then collapsed sections. */
export default function RecordDetail({ chips, actions, fields, columns, children, sx }: RecordDetailProps) {
  return <Stack spacing={1.5} sx={sx}>
    {(chips || actions) && <Stack direction="row" alignItems="center" sx={{ flexWrap: 'wrap', gap: 1 }}>
      <Stack direction="row" alignItems="center" sx={{ flexWrap: 'wrap', gap: 0.75, flex: 1, minWidth: 0 }}>{chips}</Stack>
      {actions && <Stack direction="row" alignItems="center" sx={{ flexWrap: 'wrap', gap: 0.75 }}>{actions}</Stack>}
    </Stack>}
    {fields && <DetailGrid fields={fields} columns={columns} />}
    {children && <Box>{children}</Box>}
  </Stack>;
}

export function ChipList({ items, limit = 20, mono = true }: { items: React.Key[]; limit?: number; mono?: boolean }) {
  const __uiLocale = useUILocale();
  if (items.length === 0) return null;
  return <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 0.5 }}>{items.slice(0, limit).map((item, index) => <Chip key={`${item}-${index}`} label={item} size="small" variant="outlined" sx={mono ? { fontFamily: 'monospace', fontSize: '0.75rem' } : undefined} />)}{items.length > limit && <Chip size="small" variant="outlined" label={i18nText("ui:m_5000f686d6d8f94a73f9", { arg0: items.length - limit })} />}</Box>;
}
