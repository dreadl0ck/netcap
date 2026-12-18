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

import { useState, useMemo, useCallback, useEffect } from 'react';
import {
  Box,
  Button,
  Card,
  CardContent,
  Chip,
  CircularProgress,
  IconButton,
  Paper,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  TableSortLabel,
  Typography,
  Alert,
  Collapse,
  ToggleButtonGroup,
  ToggleButton,
} from '@mui/material';
// MUI 7's Grid ignores item/xs; GridLegacy keeps the v5 API these pages use.
import Grid from '@mui/material/GridLegacy';
import {
  Refresh as RefreshIcon,
  ExpandMore as ExpandMoreIcon,
  Http as HttpIcon,
  Download as DownloadIcon,
  Cable as CableIcon,
  TableChart as TableChartIcon,
  BarChart as BarChartIcon,
  Error as ErrorIcon,
  Shield as ShieldIcon,
  Lock as LockIcon,
  VpnKey as VpnKeyIcon,
} from '@mui/icons-material';
import { rawCode } from "../lib/i18n";
import Layout from '../components/Layout';
import ResponsiveDataView from '../components/ResponsiveDataView';
import RecordDetail, { DetailGrid, DetailSection, MoreDetails } from '../components/RecordDetail';
import ConversationModal from '../components/ConversationModal';
import FileSelectorHeader from '../components/FileSelectorHeader';
import { useActiveLiveCapture } from '../hooks/useLiveCapture';
import { LIVE_DATA_REFRESH_MS } from '../lib/liveCapture';
import CommunityIDChip from '../components/CommunityIDChip';
import SearchInput from '../components/SearchInput';
import StatBox, { StatBoxGrid } from '../components/StatBox';
import { formatBytes, formatTimestamp, getBackendUrl } from '../lib/api';
import { HTTPReassemblyNotice } from '../components/RecordSemantics';

import { useNetcapRouter, useNetcapApi, useTableKeyboardNavigation, useViewMode } from '../hooks';
import { useCommunityIDFilter } from '../contexts/CommunityIDFilterContext';

import { DataChart } from '../components/DataChart';
import { translate as i18nText, richText as i18nRichText, formatNumber as i18nNumber, useLocale as useUILocale } from "../lib/i18n";
import { usePresentationSWR as useSWR, mutatePresentation as globalMutate } from "../lib/i18n";
import { renderError, translate } from "../lib/i18n";
import { scopeCaptureURL } from '../lib/captureSelection';
import { message as finalCopyMessage } from "../lib/i18n";




interface HTTPSummary {
  timestampNs?: string;
  reassemblyStatus?: string;
  timestamp: number;
  proto: string;
  method: string;
  host: string;
  url: string;
  userAgent: string;
  referer: string;
  reqContentLength: number;
  resContentLength: number;
  contentType: string;
  statusCode: number;
  srcIP: string;
  dstIP: string;
  srcPort: number;
  dstPort: number;
  flow: string;
  reqContentEncoding: string;
  resContentEncoding: string;
  serverName: string;
  resContentType: string;
  contentTypeDetected: string;
  resContentTypeDetected: string;
  doneAfter: number;
  dnsDoneAfter: number;
  firstByteAfter: number;
  tlsDoneAfter: number;
  requestHeader: { [key: string]: string };
  responseHeader: { [key: string]: string };
  parameters: { [key: string]: string };
  // Security headers
  strictTransportSecurity: string;
  contentSecurityPolicy: string;
  xContentTypeOptions: string;
  xFrameOptions: string;
  xXSSProtection: string;
  referrerPolicy: string;
  accessControlAllowOrigin: string;
  hasServerTiming: boolean;
  // Authentication and server info
  authorizationType: string;
  xForwardedFor: string;
  xRealIP: string;
  server: string;
  xPoweredBy: string;
  // JA4H fingerprinting
  ja4h: string;
  ja4hDescription: string;
  // Community ID for cross-tool correlation
  communityId: string;
}

interface HTTPResponse {
  http: HTTPSummary[];
  totalCount: number;
}

interface SecretSummary {
  timestamp: number;
  service: string;
  flow: string;
  user: string;
  password: string;
  communityId: string;
}

interface SecretsResponse {
  secrets: SecretSummary[];
  totalCount: number;
}

type HTTPSortField = 'timestamp' | 'method' | 'host' | 'statusCode' | 'size';
type SortOrder = 'asc' | 'desc';
type HTTPFilterType = 'all' | 'errors' | 'missingSecurityHeaders' | 'hasAuth';

// IPv6 hosts are bracketed so the port suffix stays unambiguous.
const endpointHost = (ip: string) => ip.includes(':') ? `[${ip}]` : ip;
const rowKeyFor = (http: { srcIP: string; dstIP: string; timestamp: number }, idx: number) => `${http.srcIP}-${http.dstIP}-${http.timestamp}-${idx}`;

export default function HTTPPage() {
  const __uiLocale = useUILocale();
  const router = useNetcapRouter();
  const api = useNetcapApi();
  const { selectedCommunityIDs, isFilterActive: isCommunityIDFilterActive } = useCommunityIDFilter();
  const [page, setPage] = useState(0);
  const [rowsPerPage, setRowsPerPage] = useState(50);
  const [searchQuery, setSearchQuery] = useState('');
  const [filterType, setFilterType] = useState<HTTPFilterType>('all');
  const [expandedRow, setExpandedRow] = useState<string | null>(null);
  const [switchingFile, setSwitchingFile] = useState(false);
  const [chartRefreshKey, setChartRefreshKey] = useState(0);
  const [sortField, setSortField] = useState<HTTPSortField>('timestamp');
  const [sortOrder, setSortOrder] = useState<SortOrder>('desc');
  const [viewMode, setViewMode] = useViewMode();
  const [conversationModalOpen, setConversationModalOpen] = useState(false);
  const [selectedHTTP, setSelectedHTTP] = useState<HTTPSummary | null>(null);

  // Fetch status and input files for capture selector
  const { data: status, mutate: mutateStatus } = useSWR('status', () => api.getStatus());
  const { data: inputFiles } = useSWR('inputFiles', () => api.getInputFiles());
  const liveCapture = useActiveLiveCapture(0, LIVE_DATA_REFRESH_MS);

  // Initialize search query from URL parameter
  useEffect(() => {
    if (router.isReady && router.query.search) {
      setSearchQuery(router.query.search as string);
    }
  }, [router.isReady, router.query.search]);

  // Fetch HTTP data
  const { data: httpData, error, mutate } = useSWR<HTTPResponse>(
    'http',
    () => api.getCaptureInventory<HTTPResponse>('http'),
    {
      // Static while viewing; follows a running live capture.
      refreshInterval: liveCapture.refreshInterval,
    }
  );

  // Fetch credentials to check which HTTP requests have secrets
  const { data: credentialsData, mutate: mutateSecrets } = useSWR<SecretsResponse>(
    'secrets',
    () => api.getCaptureInventory<SecretsResponse>('secrets'),
    {
      // Static while viewing; follows a running live capture.
      refreshInterval: liveCapture.refreshInterval,
    }
  );

  const httpRecords = httpData?.http || [];
  const totalCount = httpData?.totalCount || 0;

  // Build a set of community IDs that have credentials for quick lookup
  const credentialCommunityIds = useMemo(() => {
    const ids = new Set<string>();
    if (credentialsData?.secrets) {
      for (const cred of credentialsData.secrets) {
        if (cred.communityId) {
          ids.add(cred.communityId);
        }
      }
    }
    return ids;
  }, [credentialsData]);

  // Helper function to check if an HTTP request has credentials
  const hasSecrets = useCallback((http: HTTPSummary): boolean => {
    return http.communityId ? credentialCommunityIds.has(http.communityId) : false;
  }, [credentialCommunityIds]);

  // Handle sort column click
  const handleSort = (field: HTTPSortField) => {
    if (sortField === field) {
      setSortOrder(sortOrder === 'asc' ? 'desc' : 'asc');
    } else {
      setSortField(field);
      setSortOrder('asc');
    }
    setPage(0);
  };

  // Apply filters and sorting
  const filteredHTTP = useMemo(() => {
    let filtered = httpRecords;

    // Apply Community ID filter first (if active)
    if (isCommunityIDFilterActive && selectedCommunityIDs.size > 0) {
      filtered = filtered.filter(h => 
        h.communityId && selectedCommunityIDs.has(h.communityId)
      );
    }

    // Apply HTTP filter type
    if (filterType !== 'all') {
      filtered = filtered.filter(http => {
        switch (filterType) {
          case 'errors':
            return http.statusCode >= 400;
          case 'missingSecurityHeaders':
            // Check if ANY of the important security headers are missing
            return !http.strictTransportSecurity && !http.contentSecurityPolicy && 
                   !http.xFrameOptions && !http.xContentTypeOptions;
          case 'hasAuth':
            return Boolean(http.authorizationType);
          default:
            return true;
        }
      });
    }

    // Apply search filter
    if (searchQuery) {
      // Handle special filters for threat hunting
      const queryLower = searchQuery.toLowerCase();
      
      if (queryLower === 'errors') {
        // Filter for error status codes (4xx/5xx)
        filtered = filtered.filter(h => h.statusCode >= 400);
      } else if (queryLower === 'ip-host') {
        // Filter for requests to IP addresses instead of domains
        filtered = filtered.filter(h => {
          const host = h.host || '';
          // Check if host is an IP address (simple regex)
          return /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/.test(host);
        });
      } else {
        const searchTerms = searchQuery
          .split(/[,\s]+/)
          .map(term => term.trim())
          .filter(term => term.length > 0);
        
        filtered = filtered.filter(h => {
          return searchTerms.some(query => {
            const termLower = query.toLowerCase();
            return (
              h.srcIP.toLowerCase().includes(termLower) ||
              h.dstIP.toLowerCase().includes(termLower) ||
              (h.host || '').toLowerCase().includes(termLower) ||
              (h.url || '').toLowerCase().includes(termLower) ||
              (h.method || '').toLowerCase().includes(termLower) ||
              (h.userAgent || '').toLowerCase().includes(termLower) ||
              (h.statusCode.toString()).includes(query) ||
              // Also search in request/response headers for Authorization etc.
              Object.keys(h.requestHeader || {}).some(k => k.toLowerCase().includes(termLower)) ||
              Object.values(h.requestHeader || {}).some(v => v.toLowerCase().includes(termLower))
            );
          });
        });
      }
    }

    // Apply sorting with stable secondary sort by timestamp and communityId
    filtered = [...filtered].sort((a, b) => {
      let comparison = 0;
      switch (sortField) {
        case 'timestamp':
          comparison = a.timestamp - b.timestamp;
          break;
        case 'method':
          comparison = (a.method || '').localeCompare(b.method || '');
          break;
        case 'host':
          comparison = (a.host || '').localeCompare(b.host || '');
          break;
        case 'statusCode':
          comparison = a.statusCode - b.statusCode;
          break;
        case 'size':
          comparison = (a.reqContentLength + a.resContentLength) - (b.reqContentLength + b.resContentLength);
          break;
      }
      // Stable secondary sort by timestamp then communityId for consistent ordering
      if (comparison === 0) {
        comparison = a.timestamp - b.timestamp;
        if (comparison === 0) {
          comparison = (a.communityId || '').localeCompare(b.communityId || '');
        }
      }
      return sortOrder === 'asc' ? comparison : -comparison;
    });

    return filtered;
  }, [httpRecords, searchQuery, sortField, sortOrder, isCommunityIDFilterActive, selectedCommunityIDs, filterType]);

  // Paginate HTTP records
  const paginatedHTTP = filteredHTTP.slice(
    page * rowsPerPage,
    page * rowsPerPage + rowsPerPage
  );

  // Generate row keys for keyboard navigation
  const rowKeys = useMemo(() => 
    paginatedHTTP.map((http, idx) => `${http.srcIP}-${http.dstIP}-${http.timestamp}-${idx}`),
    [paginatedHTTP]
  );

  // Enable keyboard navigation for detail views (UP/DOWN arrows)
  useTableKeyboardNavigation(expandedRow, rowKeys, setExpandedRow);

  const handleChangePage = (_event: unknown, newPage: number) => {
    setPage(newPage);
  };

  const handleChangeRowsPerPage = (event: React.ChangeEvent<HTMLInputElement>) => {
    setRowsPerPage(parseInt(event.target.value, 10));
    setPage(0);
  };

  const handleRefresh = useCallback(() => {
    mutate();
    mutateSecrets();
    setChartRefreshKey(prev => prev + 1);
  }, [mutate, mutateSecrets]);

  const handleFileChange = useCallback(async (filePath: string) => {
    setSwitchingFile(true);
    try {
      const result = await api.setActiveDirectory(filePath);
      console.log('Directory changed to:', result.outputDir);
      
      await mutateStatus();
      await mutate();
      await globalMutate('status');
      
      window.dispatchEvent(new CustomEvent('directory-changed', { detail: result }));
      setChartRefreshKey(prev => prev + 1);
    } catch (err) {
      console.error('Failed to switch file:', err);
      alert(i18nText("ui:m_7ab800e4d59917b1d34c"));
    } finally {
      setSwitchingFile(false);
    }
  }, [api, mutateStatus, mutate, __uiLocale]);

  const handleRowClick = useCallback((key: string) => {
    setExpandedRow(prev => prev === key ? null : key);
  }, []);

  const handleViewConversation = useCallback((http: HTTPSummary) => {
    setSelectedHTTP(http);
    setConversationModalOpen(true);
  }, []);

  const handleCloseConversationModal = useCallback(() => {
    setConversationModalOpen(false);
    setSelectedHTTP(null);
  }, []);

  const handleDownloadPCAP = useCallback(async (http: HTTPSummary) => {
    try {
      const params = new URLSearchParams({
        srcIP: http.srcIP,
        dstIP: http.dstIP,
        srcPort: String(http.srcPort),
        dstPort: String(http.dstPort),
        protocol: 'TCP',
      });
      const downloadUrl = `${getBackendUrl()}/api/http/download-pcap?${params}`;
      
      const response = await fetch(scopeCaptureURL(downloadUrl));
      
      if (!response.ok) {
        const errorText = await response.text();
        alert(i18nText("ui:m_c63b36b2fde6b1f5d69c", { arg0: errorText }));
        return;
      }
      
      const blob = await response.blob();
      const url = window.URL.createObjectURL(blob);
      
      const a = document.createElement('a');
      a.href = url;
      a.download = `http_${http.srcIP}_${http.dstIP}_${http.method}_${http.statusCode}.pcap`;
      document.body.appendChild(a);
      a.click();
      
      window.URL.revokeObjectURL(url);
      document.body.removeChild(a);
    } catch (error) {
      console.error('Download failed:', error);
      alert(i18nText("ui:m_c63b36b2fde6b1f5d69c", { arg0: error }));
    }
  }, [__uiLocale]);

  const fileSelector = (
    <FileSelectorHeader inputFiles={inputFiles || []}
      status={status}
      switchingFile={switchingFile}
      onFileChange={handleFileChange}
      learnHint={finalCopyMessage("ui:m_5fcb3f0e126b8c6e62ec")} />
  );

  // Calculate statistics
  const stats = useMemo(() => ({
    statusErrors: httpRecords.filter(h => h.statusCode >= 400).length,
    missingSecurityHeaders: httpRecords.filter(h => 
      !h.strictTransportSecurity && !h.contentSecurityPolicy && 
      !h.xFrameOptions && !h.xContentTypeOptions
    ).length,
    hasAuthCount: httpRecords.filter(h => Boolean(h.authorizationType)).length,
  }), [httpRecords]);

  // Get status code color
  const getStatusCodeColor = (code: number) => {
    if (code >= 200 && code < 300) return 'success';
    if (code >= 300 && code < 400) return 'info';
    if (code >= 400 && code < 500) return 'warning';
    if (code >= 500) return 'error';
    return 'default';
  };

  if (error) {
    return (
      <Layout title={"HTTP"} headerAction={fileSelector}><Alert severity="error">{i18nRichText("ui:m_7eadb535f403cd92aaa7", { arg0: renderError(error) })}</Alert></Layout>
    );
  }

  const renderHTTPDetail = (http: HTTPSummary) => {
    const ms = (ns: number) => `${i18nNumber(ns / 1e6, { minimumFractionDigits: 2, maximumFractionDigits: 2, useGrouping: false })} ms`;
    const contentTypes = [...new Set([http.contentType, http.resContentType, http.contentTypeDetected, http.resContentTypeDetected].filter(Boolean))];
    const missingHeaders = http.statusCode > 0 ? ([['Strict-Transport-Security', http.strictTransportSecurity], ['Content-Security-Policy', http.contentSecurityPolicy], ['X-Content-Type-Options', http.xContentTypeOptions], ['X-Frame-Options', http.xFrameOptions], ['Referrer-Policy', http.referrerPolicy]] as const).filter(([, value]) => !value).map(([name]) => name) : [];
    const server = http.server || http.serverName;
    const headerList = (headers: Record<string, string>) => <Box sx={{ maxHeight: 300, overflow: 'auto' }}>{Object.entries(headers).sort(([a], [b]) => a.localeCompare(b)).map(([key, value]) => <Typography key={key} variant="body2" color="text.secondary" sx={{ fontFamily: 'monospace', fontSize: '0.75rem', wordBreak: 'break-all' }}><strong>{key}:</strong> {value}</Typography>)}</Box>;
    return <RecordDetail chips={<><Chip label={http.method || '-'} size="small" color="primary" /><Chip label={http.statusCode || i18nText("ui:m_8dc598ebf1e055830140")} size="small" color={getStatusCodeColor(http.statusCode) as any} /><Typography variant="body2" sx={{ fontFamily: 'monospace', overflowWrap: 'anywhere', minWidth: 0 }}>{http.host}{http.url}</Typography><HTTPReassemblyNotice status={http.reassemblyStatus} timestampNs={http.timestampNs} /></>}
      actions={<><Button variant="outlined" startIcon={<CableIcon />} size="small" onClick={(e) => {
          e.stopPropagation();
          // Use flow identifier for exact connection matching, fallback to IP:port combination
          const searchTerm = http.flow || `${http.srcIP}:${http.srcPort}`;
          router.push(`/connections?search=${encodeURIComponent(searchTerm)}`);
        }}>{i18nText("ui:m_6e4460fb915c45550838")}</Button>{hasSecrets(http) && <Button variant="outlined" color="warning" startIcon={<VpnKeyIcon />} size="small" onClick={(e) => { e.stopPropagation(); router.push(`/secrets?search=${encodeURIComponent(http.communityId || http.srcIP)}`); }}>{i18nText("ui:m_adeca49d759ca345f2bf")}</Button>}<Button data-learn={i18nText("ui:m_c4995b0ee4ca054c906a")} variant="outlined" startIcon={<DownloadIcon />} size="small" onClick={(e) => { e.stopPropagation(); handleDownloadPCAP(http); }}>{i18nText("ui:m_866ab5d39a9b8045fa5c")}</Button></>}
      fields={[
        { label: i18nText("ui:m_b62418ba3d29bf760ea0"), value: formatTimestamp(http.timestamp, 'nanoseconds') },
        { label: i18nText("ui:m_6e3eaaf519e2d29c1f65"), mono: true, value: `${endpointHost(http.srcIP)}:${http.srcPort} → ${endpointHost(http.dstIP)}:${http.dstPort}` },
        { label: i18nText("ui:m_2d5b0d13af7edb332cfd"), value: http.proto },
        { label: i18nText("ui:m_d04cb5a7fb210036535a"), value: contentTypes.join(', ') },
        { label: i18nText("ui:m_1c25a54ae57d1671d84f"), value: formatBytes(http.reqContentLength) },
        { label: i18nText("ui:m_28e4c1bf74872a9a1ece"), value: formatBytes(http.resContentLength) },
        { label: i18nText("ui:m_7587ca5d778a40146c8e"), value: server },
        { label: i18nText("ui:m_78d21b921f1ea755a507"), wide: true, value: missingHeaders.length > 0 && <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 0.5 }}>{missingHeaders.map(name => <Chip key={name} label={name} size="small" color="warning" variant="outlined" />)}</Box> },
        { label: rawCode('User-Agent'), wide: true, mono: true, value: http.userAgent },
      ]}><MoreDetails><DetailGrid fields={[
        { label: rawCode('URL'), wide: true, mono: true, value: http.url, copy: http.url || undefined },
        { label: rawCode('Referer'), wide: true, mono: true, value: http.referer },
        { label: i18nText("ui:m_6a4f0ce993868ad48999"), value: http.reqContentEncoding },
        { label: i18nText("ui:m_578d77b5bd3b570a5c98"), value: http.resContentEncoding },
        { label: rawCode('X-Powered-By'), value: http.xPoweredBy },
        { label: i18nText("ui:m_7ab413f9626ee733a3ae"), value: http.authorizationType },
        { label: rawCode('X-Forwarded-For'), mono: true, value: http.xForwardedFor },
        { label: rawCode('X-Real-IP'), mono: true, value: http.xRealIP },
        { label: rawCode('Server-Timing'), value: http.hasServerTiming && i18nText("ui:m_79757a8088b8716c886d") },
        { label: rawCode('JA4H'), mono: true, value: http.ja4h && `${http.ja4h}${http.ja4hDescription ? ` · ${http.ja4hDescription}` : ''}`, copy: http.ja4h || undefined },
        { label: i18nText("ui:m_05fb20693d84c7cd3199"), value: http.communityId && <CommunityIDChip communityId={http.communityId} mode="text" /> },
        { label: i18nText("ui:m_aa565b4589a889a2e740"), value: http.doneAfter > 0 && ms(http.doneAfter) },
        { label: i18nText("ui:m_f8800d148f88ac72b9da"), value: http.dnsDoneAfter > 0 && ms(http.dnsDoneAfter) },
        { label: i18nText("ui:m_a3774429fb891aafc291"), value: http.tlsDoneAfter > 0 && ms(http.tlsDoneAfter) },
        { label: i18nText("ui:m_3941b5e2001aff436b6d"), value: http.firstByteAfter > 0 && ms(http.firstByteAfter) },
      ]} /></MoreDetails>{http.parameters && Object.keys(http.parameters).length > 0 && <DetailSection title={i18nText("ui:m_e4e73fe0aba8120ec080")} count={Object.keys(http.parameters).length}>{headerList(http.parameters)}</DetailSection>}{http.requestHeader && Object.keys(http.requestHeader).length > 0 && <DetailSection title={i18nText("ui:m_c5184facdf47b48f8600")} count={Object.keys(http.requestHeader).length}>{headerList(http.requestHeader)}</DetailSection>}{http.responseHeader && Object.keys(http.responseHeader).length > 0 && <DetailSection title={i18nText("ui:m_80e8dcf4b706ec3d2deb")} count={Object.keys(http.responseHeader).length}>{headerList(http.responseHeader)}</DetailSection>}</RecordDetail>;
  };

  return (
    <Layout title={"HTTP"} headerAction={fileSelector}><Box sx={{ minWidth: 0 }}>{/* View Mode Toggle */}<Box sx={{ display: 'flex', justifyContent: 'flex-end', mb: 2 }}><ToggleButtonGroup value={viewMode}
            exclusive
            onChange={(_e, newValue) => {
              if (newValue !== null) {
                setViewMode(newValue);
              }
            }}
            size="small"><ToggleButton value="table"><TableChartIcon sx={{ mr: { xs: 0, sm: 0.5 }, fontSize: 18 }} />
              {i18nRichText("ui:m_b65e2110701259d5e7dc", { tag0: (chunks: import('react').ReactNode[]) => <Box component="span" sx={{ display: { xs: 'none', sm: 'inline' } }}>{chunks}</Box> })}
            </ToggleButton><ToggleButton value="chart"><BarChartIcon sx={{ mr: { xs: 0, sm: 0.5 }, fontSize: 18 }} />
              {i18nRichText("ui:m_da105eec6af81877e667", { tag0: (chunks: import('react').ReactNode[]) => <Box component="span" sx={{ display: { xs: 'none', sm: 'inline' } }}>{chunks}</Box> })}
            </ToggleButton></ToggleButtonGroup></Box>{/* Summary Cards - Clickable Security Filters - Only show in table mode */}{viewMode === 'table' && (
        <StatBoxGrid><StatBox icon={<HttpIcon color="primary" />}
            label={i18nText("ui:m_d6075543365b498d5c08")}
            value={totalCount}
            onClick={() => { setFilterType('all'); setPage(0); }}
            isActive={filterType === 'all'}
            activeColor="primary" /><StatBox icon={<ErrorIcon color="error" />}
            label={i18nText("ui:m_2d40589104e90eeba42e")}
            value={stats.statusErrors}
            onClick={() => { setFilterType('errors'); setPage(0); }}
            isActive={filterType === 'errors'}
            activeColor="error"
            learnHint={translate("ui:m_19220ecbb78291d11107")} /><StatBox icon={<ShieldIcon color="warning" />}
            label={i18nText("ui:m_54533e5e816000d4e290")}
            value={stats.missingSecurityHeaders}
            onClick={() => { setFilterType('missingSecurityHeaders'); setPage(0); }}
            isActive={filterType === 'missingSecurityHeaders'}
            activeColor="warning"
            learnHint={translate("ui:m_81bdd11c3514d715daa8")} /><StatBox icon={<LockIcon color="info" />}
            label={i18nText("ui:m_25d77f952ecc073bffe0")}
            value={stats.hasAuthCount}
            onClick={() => { setFilterType('hasAuth'); setPage(0); }}
            isActive={filterType === 'hasAuth'}
            activeColor="info"
            learnHint={translate("ui:m_93fdf86cf1d15fcbc9d5")} /></StatBoxGrid>
        )}{/* Visualization Charts - Only show in chart mode */}{viewMode === 'chart' && (
        <Grid container spacing={2} sx={{ mb: 3 }}><Grid item xs={12} md={6}><Card sx={{ height: { xs: 300, md: 'calc(50vh - 80px)' }, minHeight: 250, maxHeight: 500 }}><CardContent sx={{ height: '100%', p: 1 }}><DataChart
                  key={`top-hosts-${chartRefreshKey}`}
                  src={`${getBackendUrl()}/api/http/top-hosts?showLegend=false`}
                  style={{
                    width: '100%',
                    height: '100%',
                    border: 'none',
                  }}
                  title={i18nText("ui:m_64c1baac22f62147ad48")} /></CardContent></Card></Grid><Grid item xs={12} md={6}><Card sx={{ height: { xs: 300, md: 'calc(50vh - 80px)' }, minHeight: 250, maxHeight: 500 }}><CardContent sx={{ height: '100%', p: 1 }}><DataChart
                  key={`status-codes-${chartRefreshKey}`}
                  src={`${getBackendUrl()}/api/http/status-codes?showLegend=false`}
                  style={{
                    width: '100%',
                    height: '100%',
                    border: 'none',
                  }}
                  title={i18nText("ui:m_73205499ce6d2b6cfdfb")} /></CardContent></Card></Grid><Grid item xs={12} md={6}><Card sx={{ height: { xs: 300, md: 'calc(50vh - 80px)' }, minHeight: 250, maxHeight: 500 }}><CardContent sx={{ height: '100%', p: 1 }}><DataChart
                  key={`methods-${chartRefreshKey}`}
                  src={`${getBackendUrl()}/api/http/methods?showLegend=false`}
                  style={{
                    width: '100%',
                    height: '100%',
                    border: 'none',
                  }}
                  title={i18nText("ui:m_efaa696fba884833bdcb")} /></CardContent></Card></Grid><Grid item xs={12} md={6}><Card sx={{ height: { xs: 300, md: 'calc(50vh - 80px)' }, minHeight: 250, maxHeight: 500 }}><CardContent sx={{ height: '100%', p: 1 }}><DataChart
                  key={`content-types-${chartRefreshKey}`}
                  src={`${getBackendUrl()}/api/http/content-types?showLegend=false`}
                  style={{
                    width: '100%',
                    height: '100%',
                    border: 'none',
                  }}
                  title={i18nText("ui:m_a5dbd36cd287cf3bd07f")} /></CardContent></Card></Grid></Grid>
        )}{/* Filters and Actions - Only show in table mode */}{viewMode === 'table' && (
        <><Box sx={{ mb: 3, display: 'flex', gap: 2, alignItems: 'center', flexWrap: 'wrap' }}><SearchInput value={searchQuery}
            onChange={(value) => {
              setSearchQuery(value);
              setPage(0);
            }}
            placeholder={i18nText("ui:m_5e75165203fb3943b6b7")}
            learnHint={translate("ui:m_40e0a29f599f50ed7d88")} /><Button
            variant="outlined" 
            startIcon={<RefreshIcon />} 
            onClick={handleRefresh}
            size="small">
            {i18nText("ui:m_230fc1b63eb3ef4e6a34")}
          </Button>{(searchQuery || filterType !== 'all') ? (
            <Typography variant="body2" color="text.secondary">
              {i18nRichText("ui:m_37869901e6712bf04af1", { arg0: filteredHTTP.length, arg1: totalCount })}
            </Typography>
          ) : null}</Box>{/* Quick Filters for HTTP Threat Hunting */}<Box sx={{ mb: 2 }}><Typography variant="caption" color="text.secondary" sx={{ display: 'block', mb: 1 }}>
            {i18nText("ui:m_ad32448c432898226600")}
          </Typography><Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap' }}><Chip label={i18nText("ui:m_5063013991b2a87d0f60")}
              size="small"
              color={searchQuery.includes('4') || searchQuery.includes('5') ? 'error' : 'default'}
              variant={searchQuery.includes('400') || searchQuery.includes('500') ? 'filled' : 'outlined'}
              onClick={() => {
                setSearchQuery(prev => prev === 'errors' ? '' : 'errors');
                setPage(0);
              }}
              title={i18nText("ui:m_0a20d58440f2a746de33")} /><Chip label={i18nText("ui:m_5f0cf0654a395848f8aa")}
              size="small"
              color={searchQuery.toLowerCase() === 'post' ? 'warning' : 'default'}
              variant={searchQuery.toLowerCase() === 'post' ? 'filled' : 'outlined'}
              onClick={() => {
                setSearchQuery(prev => prev.toLowerCase() === 'post' ? '' : 'POST');
                setPage(0);
              }}
              title={i18nText("ui:m_5f1a2d78d3d95e998c2b")} /><Chip label={i18nText("ui:m_58b8b229044d309e46f7")}
              size="small"
              color={searchQuery.toLowerCase().includes('put') || searchQuery.toLowerCase().includes('patch') ? 'warning' : 'default'}
              variant={searchQuery.toLowerCase().includes('put') || searchQuery.toLowerCase().includes('patch') ? 'filled' : 'outlined'}
              onClick={() => {
                const hasPut = searchQuery.toLowerCase().includes('put') || searchQuery.toLowerCase().includes('patch');
                setSearchQuery(hasPut ? '' : translate("ui:m_8194d186cf6998939347"));
                setPage(0);
              }}
              title={i18nText("ui:m_c39ffe28059db43c3092")} /><Chip label={i18nText("ui:m_0cabfd859031314aefc7")}
              size="small"
              color={searchQuery.toLowerCase() === 'delete' ? 'error' : 'default'}
              variant={searchQuery.toLowerCase() === 'delete' ? 'filled' : 'outlined'}
              onClick={() => {
                setSearchQuery(prev => prev.toLowerCase() === 'delete' ? '' : 'DELETE');
                setPage(0);
              }}
              title={i18nText("ui:m_1dc5604235088ee0f5fe")} /><Chip label={i18nText("ui:m_9e62bcefe8243906a204")}
              size="small"
              color={searchQuery.includes('curl') || searchQuery.includes('wget') || searchQuery.includes('python') ? 'info' : 'default'}
              variant={searchQuery.includes('curl') || searchQuery.includes('wget') || searchQuery.includes('python') ? 'filled' : 'outlined'}
              onClick={() => {
                const hasScript = searchQuery.includes('curl') || searchQuery.includes('wget') || searchQuery.includes('python');
                setSearchQuery(hasScript ? '' : translate("ui:m_3be420d327a79f6fe0d4"));
                setPage(0);
              }}
              title={i18nText("ui:m_adf4a880307656d1ea02")} /><Chip label={i18nText("ui:m_7939c4810955a2bba77c")}
              size="small"
              color={searchQuery.includes('.exe') || searchQuery.includes('.dll') ? 'error' : 'default'}
              variant={searchQuery.includes('.exe') || searchQuery.includes('.dll') ? 'filled' : 'outlined'}
              onClick={() => {
                const hasSuspicious = searchQuery.includes('.exe') || searchQuery.includes('.dll');
                setSearchQuery(hasSuspicious ? '' : translate("ui:m_30c6737cada6c903e020"));
                setPage(0);
              }}
              title={i18nText("ui:m_99e0b3b783b63faa9bb4")} /><Chip label={i18nText("ui:m_06837b6977a5c1a42f37")}
              size="small"
              color={searchQuery === 'ip-host' ? 'warning' : 'default'}
              variant={searchQuery === 'ip-host' ? 'filled' : 'outlined'}
              onClick={() => {
                setSearchQuery(prev => prev === 'ip-host' ? '' : 'ip-host');
                setPage(0);
              }}
              title={i18nText("ui:m_999177702ebf2a1eaaf5")} /><Chip label={i18nText("ui:m_87d7a010e0711f647f67")}
              size="small"
              color={searchQuery.toLowerCase().includes('authorization') ? 'warning' : 'default'}
              variant={searchQuery.toLowerCase().includes('authorization') ? 'filled' : 'outlined'}
              onClick={() => {
                setSearchQuery(prev => prev.toLowerCase().includes('authorization') ? '' : 'authorization');
                setPage(0);
              }}
              title={i18nText("ui:m_5457d87735acbc861c2a")} />{searchQuery && (
              <Chip label={i18nText("ui:m_0cb3d73ec88de1474e7b")}
                size="small"
                color="secondary"
                onClick={() => {
                  setSearchQuery('');
                  setPage(0);
                }} />
            )}</Box></Box>{/* HTTP Table */}{!httpData && !error ? (
          <Box display="flex" justifyContent="center" py={4}><CircularProgress /></Box>
        ) : totalCount === 0 ? (
          <Paper sx={{ p: 4, textAlign: 'center' }}><HttpIcon sx={{ fontSize: 60, color: 'text.secondary', mb: 2 }} /><Typography variant="h6" color="text.secondary" gutterBottom>
              {i18nText("ui:m_5805efd383c802f3e975")}
            </Typography><Typography variant="body2" color="text.secondary">
              {i18nText("ui:m_622695ca9e854ab8c713")}
            </Typography></Paper>
        ) : (
          <ResponsiveDataView data={paginatedHTTP}
            totalCount={filteredHTTP.length}
            page={page}
            rowsPerPage={rowsPerPage}
            onPageChange={handleChangePage}
            onRowsPerPageChange={handleChangeRowsPerPage}
            rowsPerPageOptions={[10, 25, 50, 100]}
            onCardClick={(http) => handleRowClick(rowKeyFor(http, paginatedHTTP.indexOf(http)))}
            renderCardDetail={(http, idx) => expandedRow === rowKeyFor(http, idx) ? renderHTTPDetail(http) : null}
            renderCard={(http) => {
              const totalSize = http.reqContentLength + http.resContentLength;
              return (
                <Card variant="outlined"><CardContent sx={{ py: 1.5, px: 2, '&:last-child': { pb: 1.5 } }}><Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 1 }}><Chip label={http.method || i18nText("ui:m_8dc598ebf1e055830140")}
                        size="small"
                        color="primary"
                        sx={{ fontSize: '0.7rem', fontWeight: 'bold' }} /><Chip label={http.statusCode || i18nText("ui:m_8dc598ebf1e055830140")}
                        size="small"
                        color={getStatusCodeColor(http.statusCode) as any}
                        sx={{ fontSize: '0.7rem' }} /><Typography variant="caption" color="text.secondary" sx={{ ml: 'auto' }}>{formatBytes(totalSize)}</Typography></Box><Typography variant="body2"
                      sx={{
                        fontFamily: 'monospace',
                        fontSize: '0.8rem',
                        fontWeight: 500,
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                        mb: 0.5,
                      }}>{http.host || i18nText("ui:m_8dc598ebf1e055830140")}</Typography><Typography variant="body2"
                      color="text.secondary"
                      sx={{
                        fontFamily: 'monospace',
                        fontSize: '0.75rem',
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                        mb: 0.5,
                      }}>{http.url || '/'}</Typography><Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>{http.contentType && (
                        <Typography variant="caption" color="text.secondary" sx={{ fontSize: '0.7rem' }}>{http.contentType.length > 30 ? http.contentType.substring(0, 30) + '...' : http.contentType}</Typography>
                      )}<Typography variant="caption" color="text.secondary" sx={{ ml: 'auto', fontSize: '0.7rem' }}>{formatTimestamp(http.timestamp, 'nanoseconds')}</Typography></Box></CardContent></Card>
              );
            }}
            desktopTable={<TableContainer component={Paper}><Table size="small"><TableHead><TableRow><TableCell width={40}></TableCell><TableCell><TableSortLabel
                        active={sortField === 'timestamp'}
                        direction={sortField === 'timestamp' ? sortOrder : 'asc'}
                        onClick={() => handleSort('timestamp')}>
                        {i18nText("ui:m_b62418ba3d29bf760ea0")}
                      </TableSortLabel></TableCell><TableCell><TableSortLabel
                        active={sortField === 'method'}
                        direction={sortField === 'method' ? sortOrder : 'asc'}
                        onClick={() => handleSort('method')}>
                        {i18nText("ui:m_883b3c5f63560e49dce6")}
                      </TableSortLabel></TableCell><TableCell><TableSortLabel
                        active={sortField === 'host'}
                        direction={sortField === 'host' ? sortOrder : 'asc'}
                        onClick={() => handleSort('host')}>
                        {i18nText("ui:m_d36e3ee418e39309c3c7")}
                      </TableSortLabel></TableCell><TableCell>URL</TableCell><TableCell><TableSortLabel
                        active={sortField === 'statusCode'}
                        direction={sortField === 'statusCode' ? sortOrder : 'asc'}
                        onClick={() => handleSort('statusCode')}>
                        {i18nText("ui:m_cf025c2b66b1d8e97700")}
                      </TableSortLabel></TableCell><TableCell align="right"><TableSortLabel
                        active={sortField === 'size'}
                        direction={sortField === 'size' ? sortOrder : 'asc'}
                        onClick={() => handleSort('size')}>
                        {i18nText("ui:m_9f40c21a49494ff4c88e")}
                      </TableSortLabel></TableCell></TableRow></TableHead><TableBody>{paginatedHTTP.map((http, idx) => {
                    const rowKey = rowKeyFor(http, idx);
                    const totalSize = http.reqContentLength + http.resContentLength;
                    return (
                      <><TableRow key={rowKey}
                          data-row-key={rowKey}
                          hover
                          onClick={() => handleRowClick(rowKey)}
                          sx={{ cursor: 'pointer', '& > *': { borderBottom: 'unset !important' } }}
                          data-learn={i18nText("ui:m_ddedeb75625057bff835")}><TableCell><IconButton size="small"><ExpandMoreIcon sx={{
                                  transform: expandedRow === rowKey ? 'rotate(180deg)' : 'rotate(0deg)',
                                  transition: 'transform 0.3s'
                                }} /></IconButton></TableCell><TableCell><Typography variant="body2" sx={{ fontFamily: 'monospace', fontSize: '0.75rem' }}>{formatTimestamp(http.timestamp, 'nanoseconds')}</Typography></TableCell><TableCell><Chip
                              label={http.method || i18nText("ui:m_8dc598ebf1e055830140")}
                              size="small"
                              color="primary"
                              sx={{ fontSize: '0.7rem' }} /></TableCell><TableCell><Typography variant="body2"
                              sx={{
                                fontFamily: 'monospace',
                                fontSize: '0.875rem',
                                maxWidth: 200,
                                overflow: 'hidden',
                                textOverflow: 'ellipsis',
                                whiteSpace: 'nowrap',
                              }}>{http.host || i18nText("ui:m_8dc598ebf1e055830140")}</Typography></TableCell><TableCell><Typography variant="body2"
                              sx={{
                                fontFamily: 'monospace',
                                fontSize: '0.75rem',
                                maxWidth: 250,
                                overflow: 'hidden',
                                textOverflow: 'ellipsis',
                                whiteSpace: 'nowrap',
                              }}>{http.url || '/'}</Typography></TableCell><TableCell><Chip
                              label={http.statusCode || i18nText("ui:m_8dc598ebf1e055830140")}
                              size="small"
                              color={getStatusCodeColor(http.statusCode) as any}
                              sx={{ fontSize: '0.7rem' }} /></TableCell><TableCell align="right"><Typography variant="body2">{formatBytes(totalSize)}</Typography></TableCell></TableRow>{/* Expandable Row Details */}<TableRow><TableCell style={{ paddingBottom: 0, paddingTop: 0 }} colSpan={7}><Collapse in={expandedRow === rowKey} timeout="auto" unmountOnExit><Box sx={{ py: 2 }}>{renderHTTPDetail(http)}</Box></Collapse></TableCell></TableRow></>
                    );
                  })}</TableBody></Table></TableContainer>} />
        )}</>
        )}</Box>{/* Conversation Modal */}{selectedHTTP && (
        <ConversationModal open={conversationModalOpen}
          onClose={handleCloseConversationModal}
          srcIP={selectedHTTP.srcIP}
          srcPort="80"
          dstIP={selectedHTTP.dstIP}
          dstPort="80"
          protocol="TCP" />
      )}</Layout>
  );
}
