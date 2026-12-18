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

import Box from '@mui/material/Box';
import Chip from '@mui/material/Chip';
import Paper from '@mui/material/Paper';
import Typography from '@mui/material/Typography';
import { useTheme } from '@mui/material/styles';
import { categoryAppearance } from '../lib/appearance';
import { RecordSemantics } from './RecordSemantics';
import OccurrenceAction from './OccurrenceAction';
import { getLocale as getUILocale, useLocale as useUILocale } from "../lib/i18n";


export interface RecordFieldsProps {
  data: any;
  level?: number;
  recordType?: string;
  evidence?: Record<string, unknown>;
}

/** Renders a decoded audit record as labelled fields; nested values recurse. */
export default function RecordFields({ data, level = 0, recordType, evidence }: RecordFieldsProps) {
  const __uiLocale = useUILocale();
  const mode = useTheme().palette.mode;
  if (data === null || data === undefined) {
    return <Typography variant="body2" color="text.secondary">—</Typography>;
  }
  
  if (typeof data === 'boolean') {
    return (
      <Chip label={String(data)} 
        size="small" 
        color={data ? "success" : "default"}
        sx={{ fontFamily: 'monospace', height: 22 }} />
    );
  }
  
  if (typeof data === 'number') {
    return (
      <Typography component="span" 
        sx={{ 
          fontFamily: 'monospace', 
          color: 'primary.main',
          fontWeight: 500,
          fontSize: '0.9rem'
        }}>{data.toLocaleString(getUILocale())}</Typography>
    );
  }
  
  if (typeof data === 'string') {
    // Check if it's an IP address
    const isIP = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(data);
    // Check if it's a timestamp (ISO format)
    const isTimestamp = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/.test(data);
    
    if (isIP) {
      return (
        <Chip label={data} 
          size="small"
          sx={{ 
            fontFamily: 'monospace',
            bgcolor: 'info.main',
            color: 'info.contrastText',
            height: 22,
            fontSize: '0.8rem'
          }} />
      );
    }
    
    if (isTimestamp) {
      return (
        <Typography component="span"
          sx={{ 
            fontFamily: 'monospace',
            color: 'text.secondary',
            fontSize: '0.85rem'
          }}>{data}</Typography>
      );
    }
    
    return (
      <Typography component="span"
        sx={{ 
          fontFamily: 'monospace',
          fontSize: '0.9rem'
        }}>{data}</Typography>
    );
  }
  
  if (Array.isArray(data)) {
    if (data.length === 0) {
      return <Typography variant="body2" color="text.secondary">[]</Typography>;
    }
    
    // For simple arrays (primitives), show inline
    if (data.every(item => typeof item !== 'object' || item === null)) {
      return (
        <Typography component="p" sx={{ m: 0, fontFamily: 'monospace', fontSize: '0.9rem', overflowWrap: 'anywhere' }}>
          {data.map(item => String(item)).join(', ')}
        </Typography>
      );
    }
    
    // For complex arrays, show as list
    return (
      <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1, mt: 0.5 }}>{data.map((item, idx) => (
          <Paper key={`item-${idx}-${JSON.stringify(item).substring(0, 50)}`} sx={{ p: 1, bgcolor: 'background.default' }}><RecordFields data={item} level={level + 1} /></Paper>
        ))}</Box>
    );
  }
  
  if (typeof data === 'object') {
    const entries = Object.entries(data);
    if (entries.length === 0) {
      return <Typography variant="body2" color="text.secondary">{'{}'}</Typography>;
    }
    
    return (
      <Box sx={{ display: 'flex', flexDirection: 'column', gap: level === 0 ? 0.75 : 0.5 }}>{level === 0 && <RecordSemantics data={evidence || data} recordType={recordType} />}{level === 0 && <OccurrenceAction data={evidence || data} />}{entries.map(([key, value]) => {
          const fieldColor = categoryAppearance(key, mode);
          
          return (
            <Box key={key}
              sx={{ 
                display: 'flex',
                flexDirection: 'row',
                alignItems: 'flex-start',
                gap: 1.5,
                borderLeft: level > 0 ? 2 : 0,
                borderColor: 'divider',
                pl: level > 0 ? 1.5 : 0
              }}><Box sx={{ 
                  minWidth: level === 0 ? { xs: 100, sm: 180 } : { xs: 80, sm: 140 },
                  maxWidth: level === 0 ? { xs: 120, sm: 180 } : { xs: 100, sm: 140 },
                  pt: 0.2
                }}><Chip label={key}
                  size="small"
                  sx={{
                    bgcolor: fieldColor.background,
                    color: fieldColor.foreground,
                    border: '1px solid', borderColor: fieldColor.border,
                    fontWeight: 600,
                    fontFamily: 'monospace',
                    fontSize: '0.8rem',
                    height: 22,
                    maxWidth: '100%',
                    '& .MuiChip-label': {
                      px: 1.2
                    }
                  }} /></Box><Box sx={{ flex: 1, minWidth: 0, pt: 0.2 }}><RecordFields data={value} level={level + 1} /></Box></Box>
          );
        })}</Box>
    );
  }
  
  return (
    <Typography component="span" sx={{ fontFamily: 'monospace' }}>{String(data)}</Typography>
  );
}
