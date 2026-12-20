import type { ReactNode } from 'react';
import { Alert, Box, Chip, Stack, Tooltip, Typography } from '@mui/material';

import { useNetcapApi } from '../hooks';
import type { ArtifactAnalysisReport, OfflineSelection } from '../lib/api';
import { DetailSection } from './RecordDetail';
import { translate as i18nText, useLocale as useUILocale } from "../lib/i18n";
import { usePresentationSWR as useSWR } from "../lib/i18n";

/** Per-artifact result chips; capture-wide coverage and raw details stay in a collapsed section. */
export function ArtifactAnalysisSummary({ report, sha256, leading, children }: { report: ArtifactAnalysisReport; sha256?: string; leading?: ReactNode; children?: ReactNode }) {
  const __uiLocale = useUILocale();
  const selected = sha256 ? report.results[sha256] : undefined;
  const coverage = i18nText("ui:m_1d9597d0f9db96b2f931", { arg0: report.state, arg1: Object.keys(report.results).length, arg2: report.rejected, arg3: report.state === 'partial' ? i18nText("ui:m_0718bc6022666d0999ff") : '' });
  return <Stack spacing={1} sx={{ mb: 2 }}>
    <Stack direction="row" alignItems="center" sx={{ flexWrap: 'wrap', gap: 1 }}>{leading}{selected?.analyzers.map(result => <Chip key={result.engine} size="small" variant="outlined"
      color={result.state === 'completed' ? (result.outcome === 'matched' ? 'warning' : 'success') : 'error'}
      label={`${result.engine}: ${result.state}${result.outcome ? ` · ${result.outcome}` : ''}${result.matches?.length ? ` · ${result.matches.join(', ')}` : ''}${result.classification ? ` · ${result.classification.Label}` : ''}${result.error ? ` · ${result.error}` : ''}`} />)}{sha256 && !selected && <Tooltip title={i18nText("ui:m_6dc6f23642411245fab7")}><Chip size="small" variant="outlined" label={i18nText("ui:m_96e1d5559a683ecb20d7")} /></Tooltip>}{report.state !== 'complete' && <Tooltip title={coverage}><Chip size="small" variant="outlined" color="warning" label={i18nText("ui:m_e32b6b5b0457e3452709")} /></Tooltip>}</Stack>
    <DetailSection title={i18nText("ui:m_41a22ec2ba7900837b0e")}><Stack spacing={0.5}><Typography variant="body2">{coverage}</Typography>{report.analyzers?.map(engine => <Typography key={engine.engine} variant="body2">{engine.engine}: {engine.state}</Typography>)}{report.extractionIssues?.length ? <Box><Typography variant="caption" color="text.secondary">{i18nText("ui:m_66739c3f3664cefa0699")}</Typography>{report.extractionIssues.map((issue, i) => <Typography key={i} variant="body2">{issue}</Typography>)}</Box> : null}{children}</Stack></DetailSection>
  </Stack>;
}

export default function ArtifactAnalysisPanel({ selection, sha256, leading, children }: { selection: OfflineSelection; sha256?: string; leading?: ReactNode; children?: ReactNode }) {
  const __uiLocale = useUILocale();
  const api = useNetcapApi();
  const { data, error } = useSWR(['artifact-analysis', selection.inputFile, selection.sessionId], () => api.getArtifactAnalysis(selection), { refreshInterval: 5000, shouldRetryOnError: false });
  if (error && error.status !== 404) return <Alert severity="error" sx={{ mb: 2 }}>{i18nText("ui:m_134411e40a6641adb4a0", { arg0: error.message })}</Alert>;
  if (!data) return <Stack spacing={1} sx={{ mb: 2 }}><Stack direction="row" alignItems="center" sx={{ flexWrap: 'wrap', gap: 1 }}>{leading}{error ? <Tooltip title={i18nText("ui:m_89fc5a1dcf535dd15fbe")}><Chip size="small" variant="outlined" label={i18nText("ui:m_9ae18be6ae55b580b734")} /></Tooltip> : <Typography variant="body2" color="text.secondary">{i18nText("ui:m_d4dc58ff9032458f4cee")}</Typography>}</Stack>{children && <DetailSection title={i18nText("ui:m_41a22ec2ba7900837b0e")}>{children}</DetailSection>}</Stack>;
  return <ArtifactAnalysisSummary report={data} sha256={sha256} leading={leading}>{children}</ArtifactAnalysisSummary>;
}
