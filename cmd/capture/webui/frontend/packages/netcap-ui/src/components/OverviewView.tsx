/*
 * NETCAP - Traffic Analysis Framework
 * Copyright (c) Philipp Mieden <dreadl0ck [at] protonmail [dot] ch>
 * License: GNU General Public License v3.0
 */

import { useCallback, useEffect, useState } from 'react';
import IconButton from '@mui/material/IconButton';
import Tooltip from '@mui/material/Tooltip';
import DownloadIcon from '@mui/icons-material/Download';
import Box from '@mui/material/Box';
import Card from '@mui/material/Card';
import CardContent from '@mui/material/CardContent';
import Grid from '@mui/material/GridLegacy';
import LinearProgress from '@mui/material/LinearProgress';
import Typography from '@mui/material/Typography';
import Alert from '@mui/material/Alert';
import { useTheme } from '@mui/material/styles';
import SpeedIcon from '@mui/icons-material/Speed';
import InsertDriveFileIcon from '@mui/icons-material/InsertDriveFile';
import PublicIcon from '@mui/icons-material/Public';
import StorageIcon from '@mui/icons-material/Storage';
import DatasetIcon from '@mui/icons-material/Dataset';
import TerminalIcon from '@mui/icons-material/Terminal';

import { formatBytes, getBackendUrl } from '../lib/api';
import { appearanceTokens } from '../lib/appearance';

import { useNetcapApi, useNetcapRouter } from '../hooks';
import { useMultiCapture } from './CaptureChips';

import { DataChart, type ChartItem } from './DataChart';
import { countryCode } from '../lib/countries';
import { chartText } from '../lib/displayChart';
import { ShowcaseStory } from './ShowcaseStory';
import StatBox, { StatBoxGrid } from './StatBox';
import { translate as i18nText, richText as i18nRichText, formatNumber as i18nNumber, getLocale as getUILocale, useLocale as useUILocale } from "../lib/i18n";
import { usePresentationSWR as useSWR } from "../lib/i18n";
import { useActiveLiveCapture } from '../hooks/useLiveCapture';
import { captureLabel, formatPacketRate, liveCoverageText } from '../lib/liveCapture';


const SECTION_TITLE_SX = { fontWeight: 600, mb: 1 } as const;
// The map takes the rest of the page. A flat card in the chart's own canvas
// colour keeps the title row from reading as a band above a nested panel.
const MAP_CARD_SX = (canvas: string) => ({ flex: 1, minHeight: 360, display: 'flex', flexDirection: 'column', background: canvas }) as const;
const MAP_CONTENT_SX = { flex: 1, minHeight: 0, display: 'flex', flexDirection: 'column', py: 1.5, '&:last-child': { pb: 1.5 } } as const;

interface Props {
  scope: string;
}

/** The connections page filtered to a clicked map country, or null for a country without data. */
export function countryConnectionsPath(item: ChartItem): string | null {
  const code = item.componentType === 'geo' ? countryCode(item.region?.country) : item.componentType === 'series' ? countryCode(item.name) : null;
  return code ? `/connections?country=${code}` : null;
}

export default function OverviewView({ scope }: Props) {
  // Tile mode: the card carries the title and the download button.
  const [mapDetails, setMapDetails] = useState<{ note: string; save: () => void }>();
  const __uiLocale = useUILocale();
  const api = useNetcapApi();
  const multi = useMultiCapture();
  const canvas = appearanceTokens(useTheme().palette.mode).canvas;
  const router = useNetcapRouter();
  // The connections page keeps the capture selection; router.push carries a URL session.
  const openCountry = useCallback((item: ChartItem) => {
    const path = countryConnectionsPath(item);
    if (path) router.push(path);
  }, [router]);

  const { data: status, mutate: mutateStatus } = useSWR('status', () => api.getStatus(), { refreshInterval: 2000 });
  const liveCapture = useActiveLiveCapture();
  const { data: stats, mutate: mutateStats } = useSWR(['stats', scope], () => api.getStats(), {
    refreshInterval: status?.isProcessing ? 1000 : liveCapture.refreshInterval,
  });
  const live = stats?.live;
  // Scope is forwarded to audit-stats / audit-files; "all" maps to backend's
  // aggregate path, anything else to a per-pcap subset.
  const auditScope = scope;
  const { data: auditStats, mutate: mutateAuditStats } = useSWR(['auditStats', scope], () => api.getAuditStats(scope), {
    refreshInterval: liveCapture.live ? liveCapture.refreshInterval : status?.isProcessing ? 5000 : 10000,
  });
  const { data: inputFiles } = useSWR('inputFiles', () => api.getInputFiles());
  const { data: auditFiles, mutate: mutateAuditFiles } = useSWR(['auditFiles', scope], () => api.getAuditFiles(scope), { refreshInterval: liveCapture.refreshInterval });
  const { data: logFiles, mutate: mutateLogFiles } = useSWR(['logFiles', scope], () => api.getLogFiles(scope));

  // Refresh on directory change events fired by other parts of the UI.
  useEffect(() => {
    const handler = () => {
      mutateStatus();
      mutateStats();
      mutateAuditStats();
      mutateAuditFiles();
      mutateLogFiles();
    };
    window.addEventListener('directory-changed', handler);
    return () => window.removeEventListener('directory-changed', handler);
  }, [mutateStatus, mutateStats, mutateAuditStats, mutateAuditFiles, mutateLogFiles]);

  const totalAuditRecords = (auditFiles || []).reduce((sum, file) => sum + (file.recordCount || 0), 0);

  // Only count input files relevant to the current scope. For "all" or per-PCAP
  // we still report total registered captures so the user has context.
  const inputFilesCount = inputFiles?.length || 0;

  // Geo-all already aggregates across all sessions; per-pcap scope forwards.
  const geoSrc = `${getBackendUrl()}/api/visualize/geo-all?showLegend=false${auditScope ? `&scope=${encodeURIComponent(auditScope)}` : ''}`;

  return (
    <Box sx={{ flex: 1, display: 'flex', flexDirection: 'column' }}>{scope === 'current' && !multi && <ShowcaseStory sessionId={status?.sessionId} />}{live && (
        <Box mb={2}><Card data-testid="overview-live-capture"><CardContent><Box display="flex" alignItems="center" gap={1} mb={1.5}><SpeedIcon color="error" /><Typography variant="h6">{i18nText("ui:m_885a2f4d1a9b018f38ec")}</Typography><Typography variant="body2" sx={{ ml: 'auto', fontFamily: 'var(--netcap-mono)' }}>{liveCapture.file ? captureLabel(liveCapture.file) : stats?.processingStats?.currentFile}</Typography></Box><Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 3 }}><Typography variant="body2">{i18nText("ui:m_94ab2e0e70b26bb01a5b", { arg0: live.packets })}</Typography><Typography variant="body2">{formatPacketRate(live.packetsPerSecond)}</Typography><Typography variant="body2">{i18nText("ui:m_b51187a1af8edb545759", { arg0: formatBytes(live.capturedBytes) })}</Typography>{live.kernelDrops !== undefined && <Typography variant="body2" color={live.kernelDrops > 0 ? 'warning.main' : undefined}>{i18nText("ui:m_b2dfada6dfcede7a3af8", { arg0: live.kernelDrops })}</Typography>}</Box>{liveCoverageText(live) && <Alert severity="warning" sx={{ mt: 1.5 }}>{liveCoverageText(live)}</Alert>}</CardContent></Card></Box>
      )}{status?.isProcessing && !live && stats?.processingStats && (
        <Box mb={2}><Card sx={{ borderColor: 'primary.main' }}><CardContent><Box display="flex" alignItems="center" gap={1} mb={2}><SpeedIcon color="primary" /><Typography variant="h6">{i18nText("ui:m_edb9732a0e38a2035859")}</Typography><Box sx={{ ml: 'auto', display: 'flex', alignItems: 'center', gap: 0.75, color: 'success.main', fontFamily: 'var(--netcap-mono)', fontSize: '0.68rem' }}><Box sx={{ width: 7, height: 7, borderRadius: '50%', bgcolor: 'success.main', boxShadow: 'none' }} />{i18nText("ui:m_1c60a0eefc2b38261cab")}
                </Box></Box>{status.isServiceMode ? (
                <Grid container spacing={3}><Grid item xs={12} md={6}><Box display="flex" alignItems="center" gap={2} mb={1}><InsertDriveFileIcon fontSize="small" color="action" /><Typography variant="body2">{i18nRichText("ui:m_450817484cf1f3043c75", { tag0: (chunks: import('react').ReactNode[]) => <strong>{chunks}</strong> })}</Typography></Box><Typography variant="h6" sx={{ ml: 4, fontFamily: 'monospace' }}>{stats.processingStats.currentFile || i18nText("ui:m_a5d19b9b86ff54945f03")}</Typography></Grid><Grid item xs={12} md={6}><Box display="flex" alignItems="center" gap={2} mb={1}><Typography variant="body2">{i18nRichText("ui:m_b2eca18914dff22e0975", { tag0: (chunks: import('react').ReactNode[]) => <strong>{chunks}</strong> })}</Typography></Box><Typography variant="h6" sx={{ ml: 4 }}>
                      {i18nRichText("ui:m_4e3fae4e355d1e536caa", { arg0: stats.processingStats.queueLength || 0 })}
                    </Typography><Typography variant="caption" color="text.secondary" sx={{ ml: 4 }}>
                      {i18nRichText("ui:m_779d16815bd54b46486a", { arg0: stats.processingStats.jobsProcessed || 0, arg1: stats.processingStats.jobsScheduled || 0 })}
                    </Typography></Grid></Grid>
              ) : (
                <Grid container spacing={2}><Grid item xs={12}><Box display="flex" alignItems="center" gap={2} mb={1}><InsertDriveFileIcon fontSize="small" color="action" /><Typography variant="body2">{i18nRichText("ui:m_eeb29dafec063150220b", { arg0: stats.processingStats.currentFile || i18nText("ui:m_8dc598ebf1e055830140"), tag0: (chunks: import('react').ReactNode[]) => <strong>{chunks}</strong> })}</Typography></Box><Typography variant="body2" color="text.secondary" sx={{ ml: 4 }}>
                      {i18nRichText("ui:m_e05e0568969bdbcfd997", { arg0: stats.processingStats.fileIndex, arg1: stats.processingStats.totalFiles })}
                    </Typography></Grid><Grid item xs={12}><Box mb={1}><Box display="flex" justifyContent="space-between" mb={0.5}><Typography variant="body2" color="text.secondary">{i18nText("ui:m_3655e2cfacf3ff0820fd")}</Typography><Typography variant="body2" fontWeight="bold">{i18nNumber(stats.processingStats.progressPercent, { minimumFractionDigits: 1, maximumFractionDigits: 1, useGrouping: false })}%</Typography></Box><LinearProgress variant="determinate" value={stats.processingStats.progressPercent} sx={{ height: 8, borderRadius: 1 }} /></Box><Typography variant="caption" color="text.secondary">
                      {i18nRichText("ui:m_6f1bb631d0132e391ea4", { arg0: stats.processingStats.packetsProcessed.toLocaleString(getUILocale()), arg1: stats.processingStats.totalPackets })}
                    </Typography></Grid></Grid>
              )}</CardContent></Card></Box>
      )}{auditStats && (auditStats.exploitCount > 0 || auditStats.vulnerabilityCount > 0 || auditStats.secretCount > 0 || auditStats.softwareCount > 0) && (
        <Box>
          <Typography variant="subtitle1" sx={SECTION_TITLE_SX}>{i18nText("ui:m_1a81d5d40ef6e910ccad")}</Typography>
          <StatBoxGrid>
            <StatBox icon={null} label={i18nText("ui:m_47fd8c82c21e38ddc327")} value={auditStats.exploitCount} />
            <StatBox icon={null} label={i18nText("ui:m_dcd77622dbed6480723d")} value={auditStats.vulnerabilityCount} />
            <StatBox icon={null} label={i18nText("ui:m_e07371b6b8d7ea089087")} value={auditStats.secretCount} />
            <StatBox icon={null} label={i18nText("ui:m_99c431556bb898cfc4c6")} value={auditStats.softwareCount} />
          </StatBoxGrid>
        </Box>
      )}<StatBoxGrid>
        <StatBox icon={<StorageIcon color="primary" />} label={i18nText("ui:m_e4f95cae6c8955928534")} value={inputFilesCount} />
        <StatBox icon={<DatasetIcon color="secondary" />} label={i18nText("ui:m_2532227a0436e915130b")} value={auditFiles?.length || 0} />
        <StatBox icon={<PublicIcon color="info" />} label={i18nText("ui:m_8d0f39c8c61ddd849518")} value={totalAuditRecords} />
        <StatBox icon={<TerminalIcon color="success" />} label={i18nText("ui:m_645dd13a0d169310324b")} value={logFiles?.length || 0} />
      </StatBoxGrid>{totalAuditRecords > 0 && (
        <Card data-testid="overview-geo-map" sx={MAP_CARD_SX(canvas)}><CardContent sx={MAP_CONTENT_SX}><Box display="flex" alignItems="center" gap={1} mb={1}><PublicIcon color="primary" fontSize="small" /><Typography variant="subtitle1" sx={{ fontWeight: 600, flex: 1 }}>{i18nText("ui:m_0715ed77873d72a3b553")}</Typography>{mapDetails && <Tooltip title={chartText(getUILocale(), 'Save as Image')}><IconButton size="small" sx={{ my: -0.75 }} onClick={mapDetails.save}><DownloadIcon fontSize="small" /></IconButton></Tooltip>}</Box><Box sx={{ flex: 1, minHeight: 0 }}><DataChart key={scope}
                  src={geoSrc} onDetails={setMapDetails} onItemClick={openCountry} clickHint={i18nText("ui:m_8d6d07dd6e37d3f0b574")}
                  style={{ width: '100%', height: '100%', border: 'none', display: 'block' }}
                  title={i18nText("ui:m_26416df1cb50ccf4334b")} /></Box></CardContent></Card>
      )}</Box>
  );
}
