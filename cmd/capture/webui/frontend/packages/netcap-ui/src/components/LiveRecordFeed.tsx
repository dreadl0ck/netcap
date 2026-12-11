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

import { useEffect, useRef, useState, type ReactNode } from 'react';
import { Alert, Box, Button, Checkbox, Chip, FormControlLabel, Paper, Stack, Switch, Typography } from '@mui/material';
import PauseIcon from '@mui/icons-material/Pause';
import PlayArrowIcon from '@mui/icons-material/PlayArrow';
import { useAuditFollow } from '../hooks/useLiveCapture';
import { LIVE_FOLLOW_CAP } from '../lib/liveCapture';
import { syntaxHighlightJSON } from '../lib/html';
import { formatRecordUnits } from '../lib/recordUnits';
import { translate, useLocale } from '../lib/i18n';

export interface LiveRecordFeedProps {
  type: string | null | undefined;
  /** Following is on; the toggle is always shown so it can be turned back on. */
  enabled: boolean;
  onEnabledChange: (enabled: boolean) => void;
  filter?: string;
  communityIds?: readonly string[];
  renderRecord?: (record: Record<string, unknown>, index: number) => ReactNode;
  maxHeight?: string | number;
}

function defaultRecord(record: Record<string, unknown>) {
  return <pre style={{ margin: 0, fontFamily: 'monospace', fontSize: '0.85rem', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}
    dangerouslySetInnerHTML={{ __html: syntaxHighlightJSON(JSON.stringify(formatRecordUnits(record), null, 2)) }} />;
}

/** Newest-first follow view of a live capture's committed records, with pause and auto-scroll. */
export default function LiveRecordFeed({ type, enabled, onEnabledChange, filter, communityIds, renderRecord = defaultRecord, maxHeight = '60vh' }: LiveRecordFeedProps) {
  useLocale();
  const [paused, setPaused] = useState(false);
  const [autoScroll, setAutoScroll] = useState(true);
  const list = useRef<HTMLDivElement | null>(null);
  const follow = useAuditFollow<Record<string, unknown>>({ type, enabled, paused, filter, communityIds });

  useEffect(() => {
    if (autoScroll && list.current) list.current.scrollTop = 0;
  }, [follow.rows, autoScroll]);

  const stateText = paused ? translate('ui:status.paused')
    : follow.state === 'reconnecting' ? translate("ui:m_16ff1f016b2031309189")
    : follow.state === 'following' && follow.rows.length === 0 ? translate("ui:m_26b3d8cd96b7de48a84a")
    : follow.state === 'following' ? translate("ui:m_418d32467d13fc60b8e0") : '';

  return (
    <Box data-testid="live-record-feed">
      <Stack direction="row" spacing={1.5} alignItems="center" useFlexGap flexWrap="wrap" sx={{ mb: enabled ? 1 : 0 }}>
        <FormControlLabel data-learn={translate("ui:m_72f758651e8b5e522682")}
          control={<Switch size="small" checked={enabled} onChange={(_, checked) => onEnabledChange(checked)} />}
          label={<Box component="span" sx={{ display: 'inline-flex', alignItems: 'center', gap: 0.75 }}><Box component="span" aria-hidden sx={{ width: 8, height: 8, borderRadius: '50%', bgcolor: enabled && !paused ? 'error.main' : 'text.disabled' }} />{translate("ui:m_09c57522314e7da9a85c")}</Box>} />
        {enabled && <>
          <Button size="small" variant="outlined" startIcon={paused ? <PlayArrowIcon /> : <PauseIcon />} onClick={() => setPaused(value => !value)}>
            {paused ? translate("ui:m_de36964e435045200477") : translate("ui:m_eb0ab641d711f8bc7343")}
          </Button>
          <FormControlLabel control={<Checkbox size="small" checked={autoScroll} onChange={(_, checked) => setAutoScroll(checked)} />} label={translate("ui:m_46e3d9e3724063cd47c0")} />
          <Chip size="small" color="primary" variant="outlined" data-testid="live-record-count" label={translate("ui:m_d4a0355f8faeb7d2183e", { arg0: follow.received })} />
          {stateText && <Typography variant="caption" color="text.secondary" role="status">{stateText}</Typography>}
        </>}
      </Stack>
      {enabled && <>
        {follow.error && <Alert severity="warning" sx={{ mb: 1 }}>{translate("ui:m_c5e55df18785474ec295", { arg0: follow.error })}</Alert>}
        {follow.state === 'complete' && <Alert severity="info" sx={{ mb: 1 }}>{translate("ui:m_72ba96ffe9f3349fa522")}</Alert>}
        {follow.received > LIVE_FOLLOW_CAP && <Typography variant="caption" color="text.secondary" display="block" sx={{ mb: 1 }}>{translate("ui:m_f2b9b132b8420c0990e5", { arg0: LIVE_FOLLOW_CAP })}</Typography>}
        <Box ref={list} sx={{ maxHeight, overflow: 'auto' }}>
          {follow.rows.map((record, index) => (
            <Paper key={follow.received - index} elevation={0} variant="outlined" sx={{ p: 1.5, mb: 1 }}>{renderRecord(record, index)}</Paper>
          ))}
        </Box>
      </>}
    </Box>
  );
}
