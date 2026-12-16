/*
 * NETCAP - Traffic Analysis Framework
 * Copyright (c) Philipp Mieden <dreadl0ck [at] protonmail [dot] ch>
 * License: GNU General Public License v3.0
 */

import { forwardRef, useEffect, useState, useMemo, type CSSProperties, type ReactNode } from 'react';
import Box from '@mui/material/Box';
import Card from '@mui/material/Card';
import CardContent from '@mui/material/CardContent';
import IconButton from '@mui/material/IconButton';
import Tooltip from '@mui/material/Tooltip';
import Typography from '@mui/material/Typography';
import DownloadIcon from '@mui/icons-material/DownloadOutlined';
import Popover from '@mui/material/Popover';
import { chartText } from '../lib/displayChart';
import { getChartTypeLabel } from '../lib/chartConfig';
import EditIcon from '@mui/icons-material/Edit';
import DeleteIcon from '@mui/icons-material/Delete';
import RefreshIcon from '@mui/icons-material/Refresh';
import InfoOutlinedIcon from '@mui/icons-material/InfoOutlined';

import { getBackendUrl } from '../lib/api';
import type { DashboardChart } from '../lib/api';

import { DataChart } from './DataChart';
import { translate as i18nText, useLocale, recordTypeLabel, suppliedMetadataText } from '../lib/i18n';


interface Props {
  chart: DashboardChart;
  editing: boolean;
  available: boolean; // false if the audit record type is missing in current scope
  /** Scope passed to the chart endpoint: 'all', 'current', or a pcap id/path. */
  scope?: string;
  onEdit?: (chart: DashboardChart) => void;
  onDelete?: (chartId: string) => void;
  /** Reports whether the chart has data in the current scope. */
  onEmptyChange?: (chartId: string, empty: boolean) => void;
  // react-grid-layout passes through these props on the wrapped element
  className?: string;
  style?: CSSProperties;
  children?: ReactNode;
  onMouseDown?: (e: any) => void;
  onMouseUp?: (e: any) => void;
  onTouchEnd?: (e: any) => void;
}

const DashboardChartTile = forwardRef<HTMLDivElement, Props>(function DashboardChartTile(
  { chart, editing, available, scope, onEdit, onDelete, onEmptyChange, className, style, children, onMouseDown, onMouseUp, onTouchEnd },
  ref,
) {
  const locale = useLocale();
  const [anchor, setAnchor] = useState<HTMLButtonElement | null>(null);
  const [details, setDetails] = useState<{note: string; save: () => void}>();
  const title = suppliedMetadataText(chart, 'title');
  const [refreshKey, setRefreshKey] = useState(0);
  const chartSource = useMemo(() => {
    const params = new URLSearchParams({
      type: chart.auditType,
      field: chart.field,
      chartType: chart.chartType,
      showLegend: chart.showLegend ? 'true' : 'false',
      maxDataPoints: String(chart.maxDataPoints || 1000),
    });
    if (chart.interval) params.set('interval', chart.interval);
    if (scope) params.set('scope', scope);
    return `${getBackendUrl()}/api/chart/data?${params.toString()}`;
  }, [chart.auditType, chart.field, chart.chartType, chart.showLegend, chart.maxDataPoints, chart.interval, scope]);

  useEffect(() => {
    if (!available) onEmptyChange?.(chart.id, true);
  }, [available, chart.id, onEmptyChange]);

  return (
    <Box ref={ref}
      className={className}
      // Tile must fill its react-grid-layout cell entirely; Box defaults
      // collapse to content height otherwise.
      style={{ width: '100%', height: '100%', ...style }}
      onMouseDown={onMouseDown}
      onMouseUp={onMouseUp}
      onTouchEnd={onTouchEnd}><Card data-learn={suppliedMetadataText(chart, 'description') || undefined}
        sx={{ height: '100%', display: 'flex', flexDirection: 'column', overflow: 'hidden' }}><Box className="dashboard-tile-header"
          sx={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            px: 1.75,
            py: 0.85,
            '& .MuiIconButton-root': { color: 'text.secondary', '&:hover': {color:'primary.main'} },
            '& .MuiSvgIcon-root': { fontSize: 18 },
            cursor: editing ? 'move' : 'default',
            background: 'transparent',
          }}>
            <Typography variant="subtitle2" fontWeight={600} noWrap title={title}>{title}</Typography>
            <Box sx={{ display: 'flex', gap: 0.5, ml: 1 }} onMouseDown={(e) => e.stopPropagation()}>
              <Tooltip title={i18nText('ui:m_1cc48346b3e932af8879')}>
                <IconButton size="small" aria-expanded={Boolean(anchor)} onClick={e=>setAnchor(e.currentTarget)}><InfoOutlinedIcon /></IconButton>
              </Tooltip>
              <Popover open={Boolean(anchor)} anchorEl={anchor} onClose={()=>setAnchor(null)} anchorOrigin={{vertical:'bottom',horizontal:'right'}} transformOrigin={{vertical:'top',horizontal:'right'}}>
                <Box sx={{p:2,maxWidth:360,overflowWrap:'anywhere'}}>
                  <Typography variant="subtitle2">{title}</Typography>
                  <Typography variant="caption" color="text.secondary">{recordTypeLabel(chart.auditType)} / {chart.field} / {getChartTypeLabel(chart.chartType)}</Typography>
                  {chart.description && <Typography variant="body2" mt={1}>{suppliedMetadataText(chart, 'description')}</Typography>}
                  {details?.note && <Typography component="aside" variant="caption" color="text.secondary" sx={{mt:1.5,pt:1.5,borderTop:1,borderColor:'divider',whiteSpace:'pre-line'}}>{details.note}</Typography>}
                </Box>
              </Popover>
              {details && !editing && <Tooltip title={chartText(locale,'Save as Image')}><IconButton size="small" onClick={details.save}><DownloadIcon /></IconButton></Tooltip>}
              <Tooltip title={i18nText("ui:m_230fc1b63eb3ef4e6a34")}><IconButton size="small" onClick={() => setRefreshKey((k) => k + 1)}><RefreshIcon fontSize="small" /></IconButton></Tooltip>{editing && (
              <><Tooltip title={i18nText("ui:m_91ec71a4ce56c8d61d29")}><IconButton size="small" onClick={() => onEdit?.(chart)}><EditIcon fontSize="small" /></IconButton></Tooltip><Tooltip title={i18nText("ui:m_7d088d9465c7e460a1df")}><IconButton size="small" color="error" onClick={() => onDelete?.(chart.id)}><DeleteIcon fontSize="small" /></IconButton></Tooltip></>
            )}</Box></Box><CardContent sx={{ flex: 1, p: 0, '&:last-child': { p: 0 }, position: 'relative', minHeight: 0 }}>{!available ? (
            <Box sx={{ p: 2, height: '100%', display: 'flex', alignItems: 'center', justifyContent: 'center' }}><Typography variant="body2" color="text.secondary" align="center">
                {i18nText("ui:m_b7d6ef18736c5a923259")}
              </Typography></Box>
          ) : (
            <DataChart key={refreshKey}
              src={chartSource} onEmpty={empty => onEmptyChange?.(chart.id, empty)}
              title={title} onDetails={setDetails}
              style={{ width: '100%', height: '100%', border: 'none', display: 'block' }} />
          )}</CardContent></Card>{children}</Box>
  );
});

export default DashboardChartTile;
