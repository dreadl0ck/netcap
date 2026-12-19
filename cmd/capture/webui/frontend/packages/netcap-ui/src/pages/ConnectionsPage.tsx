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
  Tab,
  Tabs,
  ToggleButtonGroup,
  ToggleButton,
  Menu,
  MenuItem,
  Tooltip,
} from '@mui/material';
// MUI 7's Grid ignores item/xs; GridLegacy keeps the v5 API these pages use.
import Grid from '@mui/material/GridLegacy';
import {
  Refresh as RefreshIcon,
  ArrowDropDown as ArrowDropDownIcon,
  FilterList as FilterListIcon,
  ExpandMore as ExpandMoreIcon,
  Cable as CableIcon,
  Speed as SpeedIcon,
  TrendingUp as TrendingUpIcon,
  Timer as TimerIcon,
  Article as ArticleIcon,
  Download as DownloadIcon,
  TableChart as TableChartIcon,
  BarChart as BarChartIcon,
  Layers as LayersIcon,
  Hub as HubIcon,
  DeviceHub as DeviceHubIcon,
} from '@mui/icons-material';
import ResponsiveDataView from '../components/ResponsiveDataView';
import RecordDetail, { DetailGrid, MoreDetails } from '../components/RecordDetail';
import { rawCode } from "../lib/i18n";
import Layout from '../components/Layout';
import type { CaptureRef } from '../lib/captureSelection';
import { CaptureCell, CaptureHeaderCell, useMultiCapture } from '../components/CaptureChips';
import BehaviorAssetContext from '../components/BehaviorAssetContext';
import DirectionalTraffic from '../components/DirectionalTraffic';
import ConversationModal from '../components/ConversationModal';
import { useActiveLiveCapture } from '../hooks/useLiveCapture';
import { LIVE_DATA_REFRESH_MS } from '../lib/liveCapture';
import CommunityIDChip from '../components/CommunityIDChip';
import ProducerConsumerEvidence from '../components/ProducerConsumerEvidence';
import RelatedEvidence from '../components/RelatedEvidence';
import SearchInput from '../components/SearchInput';
import StatBox, { StatBoxGrid } from '../components/StatBox';
import { formatBytes, formatTimestamp, getBackendUrl } from '../lib/api';

import { useNetcapRouter, useNetcapApi, useViewMode, useTableKeyboardNavigation } from '../hooks';
import { useCommunityIDFilter } from '../contexts/CommunityIDFilterContext';

import { DataChart } from '../components/DataChart';
import { countryCode, countryName } from '../lib/countries';
import { translate as i18nText, richText as i18nRichText, formatNumber as i18nNumber, getLocale as getUILocale, useLocale as useUILocale } from "../lib/i18n";
import { usePresentationSWR as useSWR, mutatePresentation as globalMutate } from "../lib/i18n";
import { renderError, translate, formatQuantity } from "../lib/i18n";
import { rowCaptureId, scopeCaptureURL } from '../lib/captureSelection';
import { message as finalCopyMessage } from "../lib/i18n";




export interface ConnectionSummary {
  /** Captures the row came from, in multi-capture responses. */
  captures?: CaptureRef[];
  dnsResolvedName?: string;
  dnsResolvedAtNs?: string;
  dnsResolutionState?: string;
  observationId?: string;
  snapshotSequence?: string;
  timestampFirst: number;
  timestampLast: number;
  timestampFirstNs?: string;
  timestampLastNs?: string;
  linkProto: string;
  networkProto: string;
  transportProto: string;
  applicationProto: string;
  srcMAC: string;
  dstMAC: string;
  srcIP: string;
  srcPort: string;
  dstIP: string;
  dstPort: string;
  totalSize: number;
  appPayloadSize: number;
  numPackets: number;
  duration: number;
  bytesClientToServer: number;
  bytesServerToClient: number;
  numFINFlags: number;
  numRSTFlags: number;
  numACKFlags: number;
  numSYNFlags: number;
  numURGFlags: number;
  numECEFlags: number;
  numPSHFlags: number;
  numCWRFlags: number;
  numNSFlags: number;
  meanWindowSize: number;
  applications: string[];
  serverPortName: string;
  detectedProtocolName: string;
  // JA4L timing fields
  tcpRttNanos: number;
  tlsHandshakeNanos: number;
  ja4lClient: string;
  ja4lServer: string;
  synTtl: number;
  // Security behavioral analysis fields
  packetsClientToServer: number;
  packetsServerToClient: number;
  byteRatio: number;
  packetRatio: number;
  avgPacketSizeClientToServer: number;
  avgPacketSizeServerToClient: number;
  isExternal: boolean;
  isBroadcast: boolean;
  isMulticast: boolean;
  // TLS SNI
  sni: string;
  // Community ID for cross-tool correlation
  communityId: string;
}

interface ConnectionsResponse {
  connections: ConnectionSummary[];
  totalCount: number;
}

interface SecretSummary {
  communityId: string;
  flow: string;
}

interface SecretsResponse {
  secrets: SecretSummary[];
  totalCount: number;
}

type ConnectionSortField = 'endpoints' | 'protocol' | 'packets' | 'bytes' | 'duration';
type SortOrder = 'asc' | 'desc';

export type ConnectionDetailTab = 'overview' | 'traffic' | 'applications' | 'hosts' | 'evidence';

/** Hides tabs that would render nothing for this connection. */
export function detailTabAvailable(conn: Pick<ConnectionSummary, 'applications' | 'dnsResolutionState' | 'srcIP' | 'dstIP' | 'observationId' | 'bytesClientToServer' | 'bytesServerToClient'>, tab: ConnectionDetailTab): boolean {
  switch (tab) {
    case 'applications': return (conn.applications || []).length > 0 || !!conn.dnsResolutionState;
    case 'hosts': return !!(conn.srcIP || conn.dstIP);
    case 'evidence': return !!conn.observationId || conn.bytesClientToServer > 0 || conn.bytesServerToClient > 0;
    default: return true;
  }
}

function visibleDetailTab(conn: Parameters<typeof detailTabAvailable>[0], tab: ConnectionDetailTab): ConnectionDetailTab {
  return detailTabAvailable(conn, tab) ? tab : 'overview';
}

export interface ConnectionsPageProps {
  /** Custom row actions to render in the expanded row details */
  rowActions?: (row: ConnectionSummary) => React.ReactNode;
}

export default function ConnectionsPage({ rowActions }: ConnectionsPageProps = {}) {
  const __uiLocale = useUILocale();
  const router = useNetcapRouter();
  const api = useNetcapApi();
  const captureColumns = useMultiCapture() ? 1 : 0;
  const { selectedCommunityIDs, isFilterActive: isCommunityIDFilterActive } = useCommunityIDFilter();
  const [page, setPage] = useState(0);
  const [rowsPerPage, setRowsPerPage] = useState(50);
  const [searchQuery, setSearchQuery] = useState('');
  const [expandedRow, setExpandedRow] = useState<string | null>(null);
  const [detailTab, setDetailTab] = useState<ConnectionDetailTab>('overview');
  useEffect(() => { setDetailTab('overview'); }, [expandedRow]);
  const [chartRefreshKey, setChartRefreshKey] = useState(0);
  const [sortField, setSortField] = useState<ConnectionSortField>('bytes');
  const [sortOrder, setSortOrder] = useState<SortOrder>('desc');
  const [viewMode, setViewMode] = useViewMode();
  const [conversationModalOpen, setConversationModalOpen] = useState(false);
  const [selectedConnection, setSelectedConnection] = useState<ConnectionSummary | null>(null);
  const [layerFilter, setLayerFilter] = useState<'all' | 'transport' | 'network'>('all');
  const [ipVersionFilter, setIpVersionFilter] = useState<'all' | 'ipv4' | 'ipv6'>('all');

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

  const communityIds = useMemo(
    () => isCommunityIDFilterActive ? Array.from(selectedCommunityIDs).sort() : [],
    [isCommunityIDFilterActive, selectedCommunityIDs]
  );

  // Fetch only matching connections when the cross-page Community ID filter is active.
  const observationId = typeof router.query.observationId === 'string' ? router.query.observationId : '';
  const snapshotSequence = typeof router.query.snapshotSequence === 'string' ? router.query.snapshotSequence : '';
  const evidenceInputFile = typeof router.query.inputFile === 'string' ? router.query.inputFile : '';
  // ?country=BR, e.g. from a click on the overview map; the server matches either endpoint.
  const country = countryCode(typeof router.query.country === 'string' ? router.query.country : '');
  useEffect(() => { setPage(0); }, [country]);
  const clearCountry = useCallback(() => {
    const params = new URLSearchParams();
    for (const [key, value] of Object.entries(router.query)) if (key !== 'country' && typeof value === 'string') params.set(key, value);
    const query = params.toString();
    (router.replace ?? router.push)(`/connections${query ? `?${query}` : ''}`);
  }, [router]);
  const chartQuery = (path: string) => country ? `${path}${path.includes('?') ? '&' : '?'}country=${country}` : path;
  const { data: connectionsData, error, mutate } = useSWR<ConnectionsResponse>(
    ['connections', layerFilter, ipVersionFilter, communityIds, observationId, snapshotSequence, evidenceInputFile, country],
    () => {
      const params = new URLSearchParams({ layer: layerFilter, ipVersion: ipVersionFilter });
      if (country) params.set('country', country);
      communityIds.forEach(id => params.append('communityId', id));
      if (observationId || snapshotSequence) { params.set('observationId', observationId); params.set('snapshotSequence', snapshotSequence); }
      if (evidenceInputFile) params.set('inputFile', evidenceInputFile);
      return api.getCaptureInventory<ConnectionsResponse>(`connections?${params}`);
    },
    {
      // Static while viewing; follows a running live capture.
      refreshInterval: liveCapture.refreshInterval,
    }
  );

  // Fetch credentials to check which connections have secrets
  const { data: credentialsData, mutate: mutateSecrets } = useSWR<SecretsResponse>(
    'secrets',
    () => api.getCaptureInventory<SecretsResponse>('secrets'),
    {
      // Static while viewing; follows a running live capture.
      refreshInterval: liveCapture.refreshInterval,
    }
  );

  const connections = connectionsData?.connections || [];
  const totalCount = connectionsData?.totalCount || 0;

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

  // Helper function to check if a connection has credentials
  const hasSecrets = useCallback((conn: ConnectionSummary): boolean => {
    return conn.communityId ? credentialCommunityIds.has(conn.communityId) : false;
  }, [credentialCommunityIds]);

  // Helper function to get the flow identifier for credentials search
  const getFlowIdentForSecret = useCallback((conn: ConnectionSummary): string => {
    // Try to find the exact credential for this connection and return its flow
    if (credentialsData?.secrets && conn.communityId) {
      const cred = credentialsData.secrets.find(c => c.communityId === conn.communityId);
      if (cred?.flow) {
        return cred.flow;
      }
    }
    // Fallback: construct a search query from the connection details
    return `${conn.srcIP}:${conn.srcPort}`;
  }, [credentialsData]);

  // Handle sort column click
  const handleSort = (field: ConnectionSortField) => {
    if (sortField === field) {
      // Toggle sort order if clicking the same field
      setSortOrder(sortOrder === 'asc' ? 'desc' : 'asc');
    } else {
      // Set new field and default to ascending
      setSortField(field);
      setSortOrder('asc');
    }
    setPage(0); // Reset to first page when sorting changes
  };

  // Apply filters and sorting
  const filteredConnections = useMemo(() => {
    // Keep link-only observations in Records and in the explicit network view.
    let filtered = layerFilter === 'network' ? connections : connections.filter(c => c.srcIP || c.dstIP);

    // Apply Community ID filter first (if active)
    if (isCommunityIDFilterActive && selectedCommunityIDs.size > 0) {
      filtered = filtered.filter(c => 
        c.communityId && selectedCommunityIDs.has(c.communityId)
      );
    }

    // Apply search filter
    if (searchQuery) {
      // Handle special "external" filter for threat hunting
      if (searchQuery.toLowerCase() === 'external') {
        filtered = filtered.filter(c => c.isExternal);
      } else {
        // Split search query by comma or space to support multiple search terms
        const searchTerms = searchQuery
          .split(/[,\s]+/)  // Split by comma or whitespace
          .map(term => term.trim())
          .filter(term => term.length > 0);  // Remove empty strings
        
        filtered = filtered.filter(c => {
          // Build full connection string in multiple formats to support various search patterns
          const fullConnectionArrow = `${c.srcIP}:${c.srcPort}->${c.dstIP}:${c.dstPort}`.toLowerCase();
          const fullConnectionDash = `${c.srcIP}:${c.srcPort}-${c.dstIP}:${c.dstPort}`.toLowerCase();
          const fullConnectionUnicode = `${c.srcIP}:${c.srcPort}→${c.dstIP}:${c.dstPort}`.toLowerCase();
          
          // Check if connection matches ANY of the search terms (OR logic)
          return searchTerms.some(query => {
            const queryLower = query.toLowerCase();
            return (
              // Check full connection strings
              fullConnectionArrow.includes(queryLower) ||
              fullConnectionDash.includes(queryLower) ||
              fullConnectionUnicode.includes(queryLower) ||
              // Check individual fields
              c.srcIP.toLowerCase().includes(queryLower) ||
              c.dstIP.toLowerCase().includes(queryLower) ||
              c.srcPort.toLowerCase().includes(queryLower) ||
              c.dstPort.toLowerCase().includes(queryLower) ||
              (c.applicationProto || '').toLowerCase().includes(queryLower) ||
              (c.transportProto || '').toLowerCase().includes(queryLower) ||
              (c.applications || []).some(a => a.toLowerCase().includes(queryLower)) ||
              // Also search by SNI
              (c.sni || '').toLowerCase().includes(queryLower)
            );
          });
        });
      }
    }

    // Apply sorting with stable secondary sort by endpoints
    filtered = [...filtered].sort((a, b) => {
      let comparison = 0;
      switch (sortField) {
        case 'endpoints': {
          const endpointA = `${a.srcIP}:${a.srcPort}-${a.dstIP}:${a.dstPort}`;
          const endpointB = `${b.srcIP}:${b.srcPort}-${b.dstIP}:${b.dstPort}`;
          comparison = endpointA.localeCompare(endpointB);
          break;
        }
        case 'protocol': {
          const protoA = a.applicationProto || a.transportProto || '';
          const protoB = b.applicationProto || b.transportProto || '';
          comparison = protoA.localeCompare(protoB);
          break;
        }
        case 'packets':
          comparison = a.numPackets - b.numPackets;
          break;
        case 'bytes':
          comparison = a.totalSize - b.totalSize;
          break;
        case 'duration':
          comparison = a.duration - b.duration;
          break;
      }
      // Stable secondary sort by community ID or endpoints for consistent ordering
      if (comparison === 0) {
        const idA = a.communityId || `${a.srcIP}:${a.srcPort}-${a.dstIP}:${a.dstPort}`;
        const idB = b.communityId || `${b.srcIP}:${b.srcPort}-${b.dstIP}:${b.dstPort}`;
        comparison = idA.localeCompare(idB);
      }
      return sortOrder === 'asc' ? comparison : -comparison;
    });

    return filtered;
  }, [connections, searchQuery, sortField, sortOrder, isCommunityIDFilterActive, selectedCommunityIDs]);

  // Paginate connections
  const paginatedConnections = filteredConnections.slice(
    page * rowsPerPage,
    page * rowsPerPage + rowsPerPage
  );

  // Handler to view conversation - defined here to be available for keyboard navigation
  const handleViewConversation = useCallback((conn: ConnectionSummary) => {
    setSelectedConnection(conn);
    setConversationModalOpen(true);
  }, []);

  const handleChangePage = (_event: unknown, newPage: number) => {
    setPage(newPage);
  };

  const handleChangeRowsPerPage = (event: React.ChangeEvent<HTMLInputElement>) => {
    setRowsPerPage(parseInt(event.target.value, 10));
    setPage(0);
  };

  // Memoize event handlers to prevent recreation on every render
  const handleRefresh = useCallback(() => {
    mutate();
    mutateSecrets();
    // Also refresh charts
    setChartRefreshKey(prev => prev + 1);
  }, [mutate, mutateSecrets]);

  const handleRowClick = useCallback((key: string) => {
    setExpandedRow(prev => prev === key ? null : key);
  }, []);

  // ↑↓ move the expanded detail between rows, Escape closes it.
  const rowKeys = useMemo(() => paginatedConnections.map((conn, idx) => `${conn.srcIP}-${conn.srcPort}-${conn.dstIP}-${conn.dstPort}-${idx}`), [paginatedConnections]);
  useTableKeyboardNavigation(expandedRow, rowKeys, setExpandedRow);

  const handleCloseConversationModal = useCallback(() => {
    setConversationModalOpen(false);
    setSelectedConnection(null);
  }, []);

  // Find the index of the currently selected connection in the filtered list
  const selectedConnectionIndex = useMemo(() => {
    if (!selectedConnection) return -1;
    return filteredConnections.findIndex(conn =>
      conn.srcIP === selectedConnection.srcIP &&
      conn.srcPort === selectedConnection.srcPort &&
      conn.dstIP === selectedConnection.dstIP &&
      conn.dstPort === selectedConnection.dstPort
    );
  }, [selectedConnection, filteredConnections]);

  // Find the previous connection index that has payload data
  const findPreviousConnectionWithPayload = useCallback((startIdx: number): number => {
    for (let i = startIdx - 1; i >= 0; i--) {
      if (filteredConnections[i].appPayloadSize > 0) {
        return i;
      }
    }
    return -1;
  }, [filteredConnections]);

  // Find the next connection index that has payload data
  const findNextConnectionWithPayload = useCallback((startIdx: number): number => {
    for (let i = startIdx + 1; i < filteredConnections.length; i++) {
      if (filteredConnections[i].appPayloadSize > 0) {
        return i;
      }
    }
    return -1;
  }, [filteredConnections]);

  // Check if there's a previous connection with payload
  const hasPreviousWithPayload = useMemo(() => {
    return findPreviousConnectionWithPayload(selectedConnectionIndex) !== -1;
  }, [selectedConnectionIndex, findPreviousConnectionWithPayload]);

  // Check if there's a next connection with payload
  const hasNextWithPayload = useMemo(() => {
    return findNextConnectionWithPayload(selectedConnectionIndex) !== -1;
  }, [selectedConnectionIndex, findNextConnectionWithPayload]);

  // Navigate to previous connection in the modal (skip connections without payload)
  const handleNavigatePreviousConnection = useCallback(() => {
    const prevIdx = findPreviousConnectionWithPayload(selectedConnectionIndex);
    if (prevIdx !== -1) {
      const prevConnection = filteredConnections[prevIdx];
      setSelectedConnection(prevConnection);
      
      // Calculate which page this connection is on
      const targetPage = Math.floor(prevIdx / rowsPerPage);
      if (targetPage !== page) {
        setPage(targetPage);
      }
      
      // Update expanded row with the local index within the page
      const localIdx = prevIdx - (targetPage * rowsPerPage);
      const rowKey = `${prevConnection.srcIP}-${prevConnection.srcPort}-${prevConnection.dstIP}-${prevConnection.dstPort}-${localIdx}`;
      setExpandedRow(rowKey);
      
      // Scroll the row into view after state updates
      requestAnimationFrame(() => {
        const rowElement = document.querySelector(`[data-row-key="${rowKey}"]`);
        if (rowElement) {
          rowElement.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        }
      });
    }
  }, [selectedConnectionIndex, filteredConnections, page, rowsPerPage, findPreviousConnectionWithPayload]);

  // Navigate to next connection in the modal (skip connections without payload)
  const handleNavigateNextConnection = useCallback(() => {
    const nextIdx = findNextConnectionWithPayload(selectedConnectionIndex);
    if (nextIdx !== -1) {
      const nextConnection = filteredConnections[nextIdx];
      setSelectedConnection(nextConnection);
      
      // Calculate which page this connection is on
      const targetPage = Math.floor(nextIdx / rowsPerPage);
      if (targetPage !== page) {
        setPage(targetPage);
      }
      
      // Update expanded row with the local index within the page
      const localIdx = nextIdx - (targetPage * rowsPerPage);
      const rowKey = `${nextConnection.srcIP}-${nextConnection.srcPort}-${nextConnection.dstIP}-${nextConnection.dstPort}-${localIdx}`;
      setExpandedRow(rowKey);
      
      // Scroll the row into view after state updates
      requestAnimationFrame(() => {
        const rowElement = document.querySelector(`[data-row-key="${rowKey}"]`);
        if (rowElement) {
          rowElement.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        }
      });
    }
  }, [selectedConnectionIndex, filteredConnections, page, rowsPerPage, findNextConnectionWithPayload]);

  const handleDownloadPCAP = useCallback(async (conn: ConnectionSummary) => {
    try {
      // Generate download URL
      const params = new URLSearchParams({
        srcIP: conn.srcIP,
        srcPort: conn.srcPort,
        dstIP: conn.dstIP,
        dstPort: conn.dstPort,
        protocol: conn.transportProto,
      });
      if (conn.timestampFirstNs && conn.timestampLastNs) {
        params.set('startNs', conn.timestampFirstNs);
        params.set('endNs', conn.timestampLastNs);
      }
      const downloadUrl = `${getBackendUrl()}/api/connections/download-pcap?${params}`;
      
      // Fetch the file as a blob
      const response = await fetch(scopeCaptureURL(downloadUrl, rowCaptureId(conn)));
      
      if (!response.ok) {
        const errorText = await response.text();
        alert(i18nText("ui:m_c63b36b2fde6b1f5d69c", { arg0: errorText }));
        return;
      }
      
      // Get the blob and create a download link
      const blob = await response.blob();
      const url = window.URL.createObjectURL(blob);
      
      // Create a temporary anchor element and trigger download
      const a = document.createElement('a');
      a.href = url;
      a.download = `connection_${conn.srcIP}-${conn.srcPort}_${conn.dstIP}-${conn.dstPort}.pcap`;
      document.body.appendChild(a);
      a.click();
      
      // Cleanup
      window.URL.revokeObjectURL(url);
      document.body.removeChild(a);
    } catch (error) {
      console.error('Download failed:', error);
      alert(i18nText("ui:m_c63b36b2fde6b1f5d69c", { arg0: error }));
    }
  }, [__uiLocale]);

  const renderConnectionDetail = (conn: ConnectionSummary, rowKey: string) => {
    const tab = visibleDetailTab(conn, detailTab);
    const hasApplications = detailTabAvailable(conn, 'applications'), hasHosts = detailTabAvailable(conn, 'hosts'), hasEvidence = detailTabAvailable(conn, 'evidence');
    const linkOnly = !conn.srcIP && !conn.dstIP;
    const goTo: { key: string; label: string; href: string }[] = [
      ...(conn.srcIP ? [{ key: 'client-host', label: i18nText("ui:m_ecf8c7d8003c3e4d1f24"), href: `/hosts?search=${encodeURIComponent(conn.srcIP)}` }] : []),
      ...(conn.dstIP ? [{ key: 'server-host', label: i18nText("ui:m_dee3bdba29105ab5a72b"), href: `/hosts?search=${encodeURIComponent(conn.dstIP)}` }] : []),
      ...(conn.srcMAC ? [{ key: 'client-mac', label: i18nText("ui:m_8910168d81eacd4c1b59"), href: `/devices?search=${encodeURIComponent(conn.srcMAC)}` }] : []),
      ...(conn.dstMAC ? [{ key: 'server-mac', label: i18nText("ui:m_c5342d90ca96c1ce9cd7"), href: `/devices?search=${encodeURIComponent(conn.dstMAC)}` }] : []),
      ...(conn.dstIP ? [{ key: 'service', label: i18nText("ui:m_e1d47e59dd85d4abaa0f"), href: `/services?search=${encodeURIComponent(conn.dstIP)}` }] : []),
      ...(conn.srcIP ? [{ key: 'client-behavior', label: i18nText("ui:m_b002000675325fa74a86"), href: `/behavior?asset=${encodeURIComponent(conn.srcIP)}` }] : []),
      ...(conn.dstIP ? [{ key: 'server-behavior', label: i18nText("ui:m_563ca49ab9cf009beb13"), href: `/behavior?asset=${encodeURIComponent(conn.dstIP)}` }] : []),
      ...(hasSecrets(conn) ? [{ key: 'secrets', label: i18nText("ui:m_adeca49d759ca345f2bf"), href: `/secrets?search=${encodeURIComponent(getFlowIdentForSecret(conn))}` }] : []),
    ];
    const flags = ([['SYN', conn.numSYNFlags], ['ACK', conn.numACKFlags], ['FIN', conn.numFINFlags], ['RST', conn.numRSTFlags], ['PSH', conn.numPSHFlags], ['URG', conn.numURGFlags], ['ECE', conn.numECEFlags], ['CWR', conn.numCWRFlags], ['NS', conn.numNSFlags]] as const).filter(([, count]) => count > 0);
    const macFields = [
      { label: i18nText("ui:m_cac8e5f36916ae416e13"), value: conn.linkProto },
      { label: i18nText("ui:m_ac83295841b7ef2eb17c"), value: conn.srcMAC, mono: true, copy: conn.srcMAC || undefined },
      { label: i18nText("ui:m_532710c3884f09805076"), value: conn.dstMAC, mono: true, copy: conn.dstMAC || undefined },
    ];
    return <Box sx={{ py: 2 }}>{/* Actions stay above the tabs so they are visible whichever tab is open */}<Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap', alignItems: 'center', mb: 1 }} data-testid="connection-actions">{conn.appPayloadSize > 0 && (
        <Button data-learn={i18nText("ui:m_f817f770e334fe74a892")} variant="outlined" startIcon={<ArticleIcon />} size="small" onClick={(e) => { e.stopPropagation(); handleViewConversation(conn); }}>{i18nText("ui:m_905df2e65dcc2d1e18a1")}</Button>
      )}{(conn.transportProto === 'TCP' || conn.transportProto === 'UDP') && (
        <Button variant="outlined" startIcon={<DownloadIcon />} size="small" onClick={(e) => { e.stopPropagation(); handleDownloadPCAP(conn); }}>{i18nText("ui:m_866ab5d39a9b8045fa5c")}</Button>
      )}{goTo.length > 0 && <GoToMenu items={goTo} onSelect={(href) => router.push(href)} />}{/* Custom row actions from parent */}{rowActions && rowActions(conn)}</Box><Box sx={{ borderBottom: 1, borderColor: 'divider', mb: 2 }}><Tabs value={tab} onChange={(_, value) => setDetailTab(value)} variant="scrollable" scrollButtons="auto" aria-label={i18nText("ui:m_0e07624e3854b301c0e2")}><Tab value="overview" label={i18nText("ui:m_c8c10677c3bba11b7d62")} /><Tab value="traffic" label={i18nText("ui:m_4b02733bf3a2a3647925")} />{hasApplications && <Tab value="applications" label={i18nText("ui:m_22e33af3cdbf3a8a93d6")} />}{hasHosts && <Tab value="hosts" label={i18nText("ui:m_74ae2e341e215c830a8f")} />}{hasEvidence && <Tab value="evidence" label={i18nText("ui:m_8d89db0e0238614d3569")} />}</Tabs></Box>{tab === 'overview' && <RecordDetail chips={(conn.isExternal || conn.isBroadcast || conn.isMulticast) && <>{conn.isExternal && <Chip label={i18nText("ui:m_c711a1ab4dd36a7ab798")} size="small" color="warning" data-learn={i18nText("ui:m_f2947edffc218e1bbbbd")} />}{conn.isBroadcast && <Chip label={i18nText("ui:m_f5d97648864306b44e41")} size="small" color="info" />}{conn.isMulticast && <Chip label={i18nText("ui:m_f041ad44f559ef861b34")} size="small" color="secondary" />}</>} fields={[
        { label: i18nText("ui:m_08d4ba388531361e2cf4"), value: formatTimestamp(conn.timestampFirst, 'nanoseconds') },
        { label: i18nText("ui:m_722664b53e3f3855f7bb"), value: formatTimestamp(conn.timestampLast, 'nanoseconds') },
        { label: i18nText("ui:m_9777689642640ff1e001"), value: formatQuantity(conn.duration / 1e9, 's') },
        { label: i18nText("ui:m_9c49bc7f7791bccb4f01"), value: [conn.networkProto, conn.transportProto, conn.applicationProto].filter(Boolean).join(' / ') },
        { label: i18nText("ui:m_157a9e96d1598652fe50"), value: conn.serverPortName },
        { label: i18nText("ui:m_81b799cf240690a3039b"), value: conn.detectedProtocolName },
        { label: rawCode('TLS SNI'), value: conn.sni, mono: true, copy: conn.sni || undefined },
        { label: i18nText("ui:m_05fb20693d84c7cd3199"), value: conn.communityId && <CommunityIDChip communityId={conn.communityId} mode="text" /> },
        ...(linkOnly ? macFields : []),
      ]}>{!linkOnly && (conn.srcMAC || conn.dstMAC) && <MoreDetails><DetailGrid fields={macFields} /></MoreDetails>}</RecordDetail>}{tab === 'traffic' && <Grid container spacing={2}>{/* Traffic Statistics */}<Grid item xs={12}><Typography variant="subtitle2" gutterBottom>
          {i18nText("ui:m_3bc8db0bbdf6894658d0")}
        </Typography><DirectionalTraffic client={conn.bytesClientToServer} server={conn.bytesServerToClient} /><Typography variant="caption" color="text.secondary" display="block" sx={{ mt: 1 }}>
          {i18nRichText("ui:m_7cc3d81e820d86bf7152", { arg0: conn.numPackets, arg1: formatBytes(conn.appPayloadSize), arg2: formatBytes(conn.totalSize) })}
        </Typography></Grid>{(conn.packetsClientToServer > 0 || conn.packetsServerToClient > 0) && (
        <Grid item xs={12} md={6}><Typography variant="subtitle2" gutterBottom>
            {i18nText("ui:m_cf3c421f43031ebc70ae")}
          </Typography><Table size="small" aria-label={i18nText("ui:m_bbb18eb2d6e3e6325253")} sx={{ '& td, & th': { px: 1, py: 0.5 }, fontVariantNumeric: 'tabular-nums' }}><TableHead><TableRow><TableCell>{i18nText("ui:m_5f5b47ae9f5f9a2f3aee")}</TableCell><TableCell align="right">{i18nText("ui:m_3ef016cb00567258ba22")}</TableCell><TableCell align="right">{i18nText("ui:m_5c679d5f4ef56da5ae74")}</TableCell></TableRow></TableHead><TableBody><TableRow><TableCell>{i18nText("ui:m_ebe2f7ca86cd1049725b")}</TableCell><TableCell align="right">{conn.packetsClientToServer?.toLocaleString(getUILocale()) || 0}</TableCell><TableCell align="right">{conn.packetsServerToClient?.toLocaleString(getUILocale()) || 0}</TableCell></TableRow><TableRow><TableCell>{i18nText("ui:m_f0d76dd07919d693cf38")}</TableCell><TableCell align="right">{conn.avgPacketSizeClientToServer > 0 ? `${conn.avgPacketSizeClientToServer} B` : '—'}</TableCell><TableCell align="right">{conn.avgPacketSizeServerToClient > 0 ? `${conn.avgPacketSizeServerToClient} B` : '—'}</TableCell></TableRow></TableBody></Table><DetailGrid columns={2} sx={{ mt: 1 }} fields={[
            { label: i18nText("ui:m_ce19bb00cb6eb66554d1"), value: conn.byteRatio > 0 && <span data-learn={i18nText("ui:m_cbbad4da37fcda80b42a")}>{i18nNumber(conn.byteRatio, { minimumFractionDigits: 2, maximumFractionDigits: 2, useGrouping: false })}</span> },
            { label: i18nText("ui:m_2411881011731f230675"), value: conn.packetRatio > 0 && <span data-learn={i18nText("ui:m_2ca76bf6ba20762e3250")}>{i18nNumber(conn.packetRatio, { minimumFractionDigits: 2, maximumFractionDigits: 2, useGrouping: false })}</span> },
          ]} /></Grid>
      )}{conn.transportProto === 'TCP' && (
        <Grid item xs={12} md={6}><DetailGrid columns={1} fields={[
            { label: i18nText("ui:m_904071fc7fd409dfe1b3"), mono: true, value: flags.length > 0 && <>{flags.map(([name, count], index) => <Box component="span" key={name} sx={name === 'RST' ? { color: 'error.main' } : undefined}>{index > 0 ? ' · ' : ''}{name} {count.toLocaleString(getUILocale())}</Box>)}</> },
            { label: i18nText("ui:m_ae8fb41c536b29e68d73"), value: conn.meanWindowSize },
          ]} />{(conn.ja4lClient || conn.ja4lServer || conn.synTtl > 0) && <MoreDetails><DetailGrid columns={1} fields={[
            { label: rawCode('JA4L-C'), mono: true, value: conn.ja4lClient && `${conn.ja4lClient} · ${i18nText("ui:m_b58aaf7f569450b43590", { arg0: i18nNumber((conn.tcpRttNanos / 1e6), { minimumFractionDigits: 2, maximumFractionDigits: 2, useGrouping: false }) })}` },
            { label: rawCode('JA4L-S'), mono: true, value: conn.ja4lServer && `${conn.ja4lServer} · ${i18nText("ui:m_eccb397c1516acbdd1eb", { arg0: i18nNumber((conn.tlsHandshakeNanos / 1e6), { minimumFractionDigits: 2, maximumFractionDigits: 2, useGrouping: false }) })}` },
            { label: rawCode('SYN TTL'), value: conn.synTtl > 0 && i18nText("ui:m_67191d8ba6b0ebfdc934", { arg0: conn.synTtl, arg1: 256 - conn.synTtl }) },
          ]} /></MoreDetails>}</Grid>
      )}</Grid>}{visibleDetailTab(conn, detailTab) === 'applications' && <Grid container spacing={2}>{/* All Applications */}{(conn.applications || []).length > 0 && (
                                    <Grid item xs={12}><Typography variant="subtitle2" gutterBottom>
                                        {i18nRichText("ui:m_7977662d224aa0eaa0ec", { arg0: (conn.applications || []).length })}
                                      </Typography><Box sx={{ display: 'flex', gap: 0.5, flexWrap: 'wrap' }}>{(conn.applications || []).map((app) => (
                                          <Chip key={`${rowKey}-app-detail-${app}`}
                                            label={app}
                                            size="small"
                                            color="info"
                                            sx={{ fontSize: '0.75rem' }} />
                                        ))}</Box></Grid>
                                  )}{conn.dnsResolutionState && <Grid item xs={12}><Typography variant="subtitle2">{i18nText("ui:m_a9e08002f11817e777a6")}</Typography><Typography variant="body2" color="text.secondary">{conn.dnsResolutionState === 'resolved' ? i18nText("ui:m_e7bef36cde640c08ffb5", { arg0: conn.dnsResolvedName, arg1: conn.dnsResolvedAtNs }) : i18nText("ui:m_94878c933e87ed00f80a")}</Typography></Grid>}</Grid>}{visibleDetailTab(conn, detailTab) === 'hosts' && <Box>{conn.srcIP && <BehaviorAssetContext asset={conn.srcIP} />}{conn.dstIP && <BehaviorAssetContext asset={conn.dstIP} />}</Box>}{visibleDetailTab(conn, detailTab) === 'evidence' && <Grid container spacing={2}>{conn.observationId && (
                                    <Grid item xs={12}><RelatedEvidence selector={{ observationId: conn.observationId }} inputFile={evidenceInputFile || undefined} captureId={rowCaptureId(conn)} /></Grid>
                                  )}{(conn.bytesClientToServer > 0 || conn.bytesServerToClient > 0) && <Grid item xs={12}><ProducerConsumerEvidence produced={conn.bytesClientToServer} consumed={conn.bytesServerToClient} /></Grid>}</Grid>}</Box>;
  };

  // Memoize summary statistics to avoid recalculation on every render
  const stats = useMemo(() => ({
    totalBytes: connections.reduce((sum, c) => sum + c.totalSize, 0),
    avgDuration: connections.length > 0 
      ? connections.reduce((sum, c) => sum + c.duration, 0) / connections.length 
      : 0,
    uniqueProtocols: new Set(connections.map(c => c.applicationProto || c.transportProto)).size
  }), [connections]);

  if (error) {
    return (
      <Layout title={i18nText("ui:m_e2895a1bb90a495f91fe")}><Alert severity="error">{i18nRichText("ui:m_72e874f523952da49aa7", { arg0: renderError(error) })}</Alert></Layout>
    );
  }

  return (
    <Layout title={i18nText("ui:m_e2895a1bb90a495f91fe")}><Box sx={{ minWidth: 0 }}>{/* View Mode Toggle and Layer Filter */}<Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2, flexWrap: 'wrap', gap: 2 }}>{/* Filter Toggles */}<Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap' }}>{/* Layer Filter Toggle */}<ToggleButtonGroup value={layerFilter}
              exclusive
              onChange={(_e, newValue) => {
                if (newValue !== null) {
                  setLayerFilter(newValue);
                  setPage(0);
                }
              }}
              size="small"
              data-learn={i18nText("ui:m_eb02b021d9ea2d03c611")}><ToggleButton value="all"><LayersIcon sx={{ mr: { xs: 0, sm: 0.5 }, fontSize: 18 }} />
                {i18nRichText("ui:m_b4367c874681d7a0e11d", { tag0: (chunks: import('react').ReactNode[]) => <Box component="span" sx={{ display: { xs: 'none', sm: 'inline' } }}>{chunks}</Box> })}
              </ToggleButton><ToggleButton value="transport"><HubIcon sx={{ mr: { xs: 0, sm: 0.5 }, fontSize: 18 }} />
                {i18nRichText("ui:m_0d0c68c9c605e38f9b11", { tag0: (chunks: import('react').ReactNode[]) => <Box component="span" sx={{ display: { xs: 'none', sm: 'inline' } }}>{chunks}</Box> })}
              </ToggleButton><ToggleButton value="network"><DeviceHubIcon sx={{ mr: { xs: 0, sm: 0.5 }, fontSize: 18 }} />
                {i18nRichText("ui:m_a15de6b2b70ca2aad4bb", { tag0: (chunks: import('react').ReactNode[]) => <Box component="span" sx={{ display: { xs: 'none', sm: 'inline' } }}>{chunks}</Box> })}
              </ToggleButton></ToggleButtonGroup>{/* IP Version Filter Toggle */}<ToggleButtonGroup value={ipVersionFilter}
              exclusive
              onChange={(_e, newValue) => {
                if (newValue !== null) {
                  setIpVersionFilter(newValue);
                  setPage(0);
                }
              }}
              size="small"><ToggleButton value="all">
                {i18nRichText("ui:m_e4ca25bee4f9ac142fd8", { tag0: (chunks: import('react').ReactNode[]) => <Box component="span">{chunks}</Box> })}
              </ToggleButton><ToggleButton value="ipv4"><Box component="span">IPv4</Box></ToggleButton><ToggleButton value="ipv6"><Box component="span">IPv6</Box></ToggleButton></ToggleButtonGroup>{country && <Chip data-testid="connections-country-filter" color="primary" label={i18nText("ui:m_8a39b41595d646f6fa22", { arg0: countryName(country, __uiLocale) })} onDelete={clearCountry} sx={{ alignSelf: 'center' }} />}</Box>{/* View Mode Toggle */}<ToggleButtonGroup value={viewMode}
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
            </ToggleButton></ToggleButtonGroup></Box>{/* Summary Cards - Only show in table mode */}{viewMode === 'table' && (
        <StatBoxGrid><StatBox icon={<CableIcon color="primary" />}
            label={i18nText("ui:m_df42fa1f07f31c604536")}
            value={totalCount} /><StatBox icon={<TrendingUpIcon color="success" />}
            label={i18nText("ui:m_5d5e198526c29a315aa1")}
            value={formatBytes(stats.totalBytes)} /><StatBox icon={<TimerIcon color="warning" />}
            label={i18nText("ui:m_3fce9da035783ad1d5c1")}
             value={formatQuantity(stats.avgDuration / 1e9, 's')} /><StatBox icon={<SpeedIcon color="info" />}
            label={i18nText("ui:m_47cff888727c924f0ff3")}
            value={stats.uniqueProtocols} /></StatBoxGrid>
        )}{/* Visualization Charts - Only show in chart mode */}{viewMode === 'chart' && (
        <Grid container spacing={2} sx={{ mb: 3 }}><Grid item xs={12} md={6}><Card sx={{ height: { xs: 300, md: 'calc(50vh - 80px)' }, minHeight: 250, maxHeight: 500 }}><CardContent sx={{ height: '100%', p: 1 }}><DataChart
                  key={`top-by-traffic-${chartRefreshKey}`}
                  src={chartQuery(`${getBackendUrl()}/api/connections/top-by-traffic`)}
                  style={{
                    width: '100%',
                    height: '100%',
                    border: 'none',
                  }}
                  title={i18nText("ui:m_ca4b005e19b0ef531990")} /></CardContent></Card></Grid><Grid item xs={12} md={6}><Card sx={{ height: { xs: 300, md: 'calc(50vh - 80px)' }, minHeight: 250, maxHeight: 500 }}><CardContent sx={{ height: '100%', p: 1 }}><DataChart
                  key={`protocols-${chartRefreshKey}`}
                  src={chartQuery(`${getBackendUrl()}/api/connections/protocols?showLegend=false`)}
                  style={{
                    width: '100%',
                    height: '100%',
                    border: 'none',
                  }}
                  title={i18nText("ui:m_482e3d02454bb91d5c35")} /></CardContent></Card></Grid><Grid item xs={12} md={6}><Card sx={{ height: { xs: 300, md: 'calc(50vh - 80px)' }, minHeight: 250, maxHeight: 500 }}><CardContent sx={{ height: '100%', p: 1 }}><DataChart
                  key={`applications-${chartRefreshKey}`}
                  src={chartQuery(`${getBackendUrl()}/api/connections/applications`)}
                  style={{
                    width: '100%',
                    height: '100%',
                    border: 'none',
                  }}
                  title={i18nText("ui:m_ae0a28dbe2f164151ca0")} /></CardContent></Card></Grid><Grid item xs={12} md={6}><Card sx={{ height: { xs: 300, md: 'calc(50vh - 80px)' }, minHeight: 250, maxHeight: 500 }}><CardContent sx={{ height: '100%', p: 1 }}><DataChart
                  key={`duration-${chartRefreshKey}`}
                  src={chartQuery(`${getBackendUrl()}/api/connections/duration`)}
                  style={{
                    width: '100%',
                    height: '100%',
                    border: 'none',
                  }}
                  title={i18nText("ui:m_25a3bcf56e513f0ec0e5")} /></CardContent></Card></Grid></Grid>
        )}{/* Filters and Actions - Only show in table mode */}{viewMode === 'table' && (
        <><Box sx={{ mb: 3, display: 'flex', gap: 2, alignItems: 'center', flexWrap: 'wrap' }}><SearchInput value={searchQuery}
            onChange={(value) => {
              setSearchQuery(value);
              setPage(0);
            }}
            placeholder={i18nText("ui:m_c5b1bdf92d963f598468")}
            learnHint={translate("ui:m_c35db4cafb21992d4ba5")} /><Button
            variant="outlined" 
            startIcon={<RefreshIcon />} 
            onClick={handleRefresh}
            size="small">
            {i18nText("ui:m_230fc1b63eb3ef4e6a34")}
          </Button>{searchQuery ? (
            <Typography variant="body2" color="text.secondary">
              {i18nRichText("ui:m_fb8e45560167c710639e", { arg0: filteredConnections.length, arg1: totalCount })}
            </Typography>
          ) : null}<QuickFilters query={searchQuery} onChange={(next) => { setSearchQuery(next); setPage(0); }} /></Box>{/* Connections Table */}{!connectionsData && !error ? (
          <Box display="flex" justifyContent="center" py={4}><CircularProgress /></Box>
        ) : totalCount === 0 ? (
          <Paper sx={{ p: 4, textAlign: 'center' }}><CableIcon sx={{ fontSize: 60, color: 'text.secondary', mb: 2 }} /><Typography variant="h6" color="text.secondary" gutterBottom>
              {i18nText("ui:m_d5a5cea5f5402486de63")}
            </Typography><Typography variant="body2" color="text.secondary">
              {i18nText("ui:m_1a1fdc66ee2d877e57af")}
            </Typography></Paper>
        ) : (
          <ResponsiveDataView data={paginatedConnections}
            totalCount={filteredConnections.length}
            page={page}
            rowsPerPage={rowsPerPage}
            onPageChange={handleChangePage}
            onRowsPerPageChange={handleChangeRowsPerPage}
            rowsPerPageOptions={[10, 25, 50, 100]}
            onCardClick={(conn) => {
              const idx = paginatedConnections.indexOf(conn);
              const rowKey = `${conn.srcIP}-${conn.srcPort}-${conn.dstIP}-${conn.dstPort}-${idx}`;
              handleRowClick(rowKey);
            }}
            renderCardDetail={(conn, idx) => {
              const rowKey = `${conn.srcIP}-${conn.srcPort}-${conn.dstIP}-${conn.dstPort}-${idx}`;
              return expandedRow === rowKey ? renderConnectionDetail(conn, rowKey) : null;
            }}
            renderCard={(conn) => (
              <Card variant="outlined"><CardContent sx={{ py: 1.5, '&:last-child': { pb: 1.5 } }}><Box display="flex" alignItems="center" gap={0.5} flexWrap="wrap"><Typography variant="subtitle2" sx={{ fontFamily: 'monospace', fontSize: '0.8rem', color: 'error.main' }}>{conn.srcIP || conn.srcMAC || i18nText("ui:m_8dc598ebf1e055830140")}{conn.srcPort ? `:${conn.srcPort}` : ''}</Typography><Typography variant="caption" color="text.secondary">→</Typography><Typography variant="subtitle2" sx={{ fontFamily: 'monospace', fontSize: '0.8rem', color: 'primary.main' }}>{conn.dstIP || conn.dstMAC || i18nText("ui:m_8dc598ebf1e055830140")}{conn.dstPort ? `:${conn.dstPort}` : ''}</Typography></Box><Box display="flex" gap={2} mt={0.5} flexWrap="wrap" alignItems="center">{conn.transportProto && conn.transportProto !== 'Unknown' && conn.transportProto !== 'Payload' && (
                      <Chip label={conn.transportProto} size="small" color="primary" sx={{ fontSize: '0.7rem' }} />
                    )}<Typography variant="caption" color="text.secondary">{formatBytes(conn.totalSize)}</Typography><Typography variant="caption" color="text.secondary">
                      {i18nRichText("ui:m_9a343c2d3b0d6ef0ef21", { arg0: conn.numPackets.toLocaleString(getUILocale()) })}
                    </Typography>{conn.sni && (
                      <Typography variant="caption" color="success.main" sx={{ fontFamily: 'monospace', fontSize: '0.7rem' }}>{conn.sni}</Typography>
                    )}{conn.serverPortName && (
                      <Chip label={conn.serverPortName} size="small" color="secondary" variant="outlined" sx={{ fontSize: '0.65rem' }} />
                    )}</Box></CardContent></Card>
            )}
            desktopTable={<TableContainer component={Paper}><Table size="small"><TableHead><TableRow><TableCell width={40}></TableCell><TableCell><TableSortLabel
                        active={sortField === 'endpoints'}
                        direction={sortField === 'endpoints' ? sortOrder : 'asc'}
                        onClick={() => handleSort('endpoints')}>
                        {i18nText("ui:m_6e3eaaf519e2d29c1f65")}
                      </TableSortLabel></TableCell><TableCell sx={{ width: 80, minWidth: 60 }}><TableSortLabel
                        active={sortField === 'protocol'}
                        direction={sortField === 'protocol' ? sortOrder : 'asc'}
                        onClick={() => handleSort('protocol')}>
                        {i18nText("ui:m_2d5b0d13af7edb332cfd")}
                      </TableSortLabel></TableCell><TableCell align="right" sx={{ display: { xs: 'none', xl: 'table-cell' } }}><TableSortLabel
                        active={sortField === 'packets'}
                        direction={sortField === 'packets' ? sortOrder : 'asc'}
                        onClick={() => handleSort('packets')}>
                        {i18nText("ui:m_ebe2f7ca86cd1049725b")}
                      </TableSortLabel></TableCell><TableCell align="right"><TableSortLabel
                        active={sortField === 'bytes'}
                        direction={sortField === 'bytes' ? sortOrder : 'asc'}
                        onClick={() => handleSort('bytes')}>
                        {i18nText("ui:m_dc58fb07f5e14e63a67b")}
                      </TableSortLabel></TableCell><TableCell align="right" sx={{ display: { xs: 'none', xl: 'table-cell' } }}><TableSortLabel
                        active={sortField === 'duration'}
                        direction={sortField === 'duration' ? sortOrder : 'asc'}
                        onClick={() => handleSort('duration')}>
                        {i18nText("ui:m_9777689642640ff1e001")}
                      </TableSortLabel></TableCell><TableCell data-learn={i18nText("ui:m_878a1f20f87dcb00c61f")}>
                      {i18nText("ui:m_157a9e96d1598652fe50")}
                    </TableCell><TableCell data-learn={i18nText("ui:m_1afaabc0842844d8f29f")}>SNI
                    </TableCell><TableCell>{i18nText("ui:m_22e33af3cdbf3a8a93d6")}</TableCell><CaptureHeaderCell /></TableRow></TableHead><TableBody>{paginatedConnections.map((conn, idx) => {
                    const rowKey = `${conn.srcIP}-${conn.srcPort}-${conn.dstIP}-${conn.dstPort}-${idx}`;
                    return (
                      <><TableRow key={rowKey}
                          data-row-key={rowKey}
                          hover
                          onClick={() => handleRowClick(rowKey)}
                          sx={{ cursor: 'pointer', '& > *': { borderBottom: 'unset !important' } }}
                          data-learn={i18nText("ui:m_ddedeb75625057bff835")}><TableCell>
                            <IconButton size="small" aria-label={`${i18nText("ui:m_0e07624e3854b301c0e2")}: ${conn.srcIP || conn.srcMAC || '—'}${conn.srcPort ? `:${conn.srcPort}` : ''} → ${conn.dstIP || conn.dstMAC || '—'}${conn.dstPort ? `:${conn.dstPort}` : ''}`} aria-expanded={expandedRow === rowKey} onClick={event => { event.stopPropagation(); handleRowClick(rowKey); }}><ExpandMoreIcon sx={{
                                  transform: expandedRow === rowKey ? 'rotate(180deg)' : 'rotate(0deg)',
                                  transition: 'transform 0.3s'
                                }} /></IconButton></TableCell><TableCell><Box sx={{ 
                                fontFamily: 'monospace', 
                                fontSize: '0.875rem',
                                display: 'flex',
                                alignItems: 'center',
                              }}
                              data-learn={i18nText("ui:m_427bb3682999794847da")}>{conn.srcIP ? (
                                <><Box component="span" sx={{ color: 'error.main', fontWeight: 'bold' }}>{conn.srcIP}</Box>{conn.srcPort && (
                                    <><Box component="span" sx={{ color: 'text.secondary' }}>:</Box><Box component="span" sx={{ color: 'warning.main', fontWeight: 'medium' }}>{conn.srcPort}</Box></>
                                  )}<Box component="span" sx={{ color: 'text.secondary', mx: 0.5 }}>→</Box><Box component="span" sx={{ color: 'primary.main', fontWeight: 'bold' }}>{conn.dstIP}</Box>{conn.dstPort && (
                                    <><Box component="span" sx={{ color: 'text.secondary' }}>:</Box><Box component="span" sx={{ color: 'warning.main', fontWeight: 'medium' }}>{conn.dstPort}</Box></>
                                  )}</>
                              ) : (
                                <><Box component="span" sx={{ color: 'error.main', fontWeight: 'bold' }}>{conn.srcMAC || i18nText("ui:m_8dc598ebf1e055830140")}</Box><Box component="span" sx={{ color: 'text.secondary', mx: 0.5 }}>→</Box><Box component="span" sx={{ color: 'primary.main', fontWeight: 'bold' }}>{conn.dstMAC || i18nText("ui:m_8dc598ebf1e055830140")}</Box></>
                              )}</Box></TableCell><TableCell>{conn.transportProto && conn.transportProto !== 'Unknown' && conn.transportProto !== 'Payload' ? (
                              <Chip
                                label={conn.transportProto}
                                size="small"
                                color="primary"
                                sx={{ fontSize: '0.7rem' }} />
                            ) : null}</TableCell><TableCell align="right" sx={{ display: { xs: 'none', xl: 'table-cell' } }}><Typography variant="body2">{conn.numPackets.toLocaleString(getUILocale())}</Typography></TableCell><TableCell align="right"><Typography variant="body2">{formatBytes(conn.totalSize)}</Typography></TableCell><TableCell align="right" sx={{ display: { xs: 'none', xl: 'table-cell' } }}><Typography variant="body2">{i18nNumber((conn.duration / 1e9), { minimumFractionDigits: 3, maximumFractionDigits: 3, useGrouping: false })}s
                            </Typography></TableCell><TableCell>{conn.serverPortName ? (
                              <Chip
                                label={conn.serverPortName}
                                size="small"
                                color="secondary"
                                variant="outlined"
                                title={conn.serverPortName}
                                sx={{ 
                                  fontSize: '0.7rem',
                                  maxWidth: 100,
                                  '& .MuiChip-label': {
                                    overflow: 'hidden',
                                    textOverflow: 'ellipsis',
                                    whiteSpace: 'nowrap',
                                  }
                                }} />
                            ) : (
                              <Typography variant="body2" color="text.secondary" sx={{ fontSize: '0.75rem' }}>{conn.dstPort || '-'}</Typography>
                            )}</TableCell><TableCell>{conn.sni ? (
                              <Typography variant="body2" 
                                sx={{ 
                                  fontFamily: 'monospace', 
                                  fontSize: '0.8rem',
                                  color: 'success.main',
                                  fontWeight: 'medium',
                                  maxWidth: 200,
                                  overflow: 'hidden',
                                  textOverflow: 'ellipsis',
                                  whiteSpace: 'nowrap',
                                }}
                                title={conn.sni}>{conn.sni}</Typography>
                            ) : (
                              <Typography variant="body2" color="text.secondary" sx={{ fontSize: '0.75rem' }}>-
                              </Typography>
                            )}</TableCell><TableCell><Box sx={{ display: 'flex', gap: 0.5, flexWrap: 'wrap' }}>{(conn.applications || []).slice(0, 2).map((app) => (
                                <Chip key={`${rowKey}-app-${app}`}
                                  label={app}
                                  size="small"
                                  color="info"
                                  sx={{ fontSize: '0.7rem', height: 20 }}
                                  data-learn={i18nText("ui:m_e729d29607f5932b5b76")} />
                              ))}{(conn.applications || []).length > 2 && (
                                <Chip label={`+${(conn.applications || []).length - 2}`}
                                  size="small"
                                  color="info"
                                  sx={{ fontSize: '0.7rem', height: 20 }} />
                              )}</Box></TableCell><CaptureCell captures={conn.captures} /></TableRow>{/* Expandable Row Details */}<TableRow><TableCell style={{ paddingBottom: 0, paddingTop: 0 }} colSpan={9 + captureColumns}><Collapse in={expandedRow === rowKey} timeout="auto" unmountOnExit>{renderConnectionDetail(conn, rowKey)}</Collapse></TableCell></TableRow></>
                    );
                  })}</TableBody></Table></TableContainer>} />
        )}</>
        )}</Box>{/* Conversation Modal */}{selectedConnection && (
        <ConversationModal open={conversationModalOpen}
          onClose={handleCloseConversationModal}
          srcIP={selectedConnection.srcIP}
          srcPort={selectedConnection.srcPort}
          dstIP={selectedConnection.dstIP}
          dstPort={selectedConnection.dstPort}
          protocol={selectedConnection.transportProto}
          onNavigatePrevious={handleNavigatePreviousConnection}
          onNavigateNext={handleNavigateNextConnection}
          hasPrevious={hasPreviousWithPayload}
          hasNext={hasNextWithPayload}
          captureId={rowCaptureId(selectedConnection)} />
      )}</Layout>
  );
}

/** Navigation pivots for one connection, behind a single menu button. */
function GoToMenu({ items, onSelect }: { items: { key: string; label: string; href: string }[]; onSelect: (href: string) => void }) {
  const __uiLocale = useUILocale();
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  return <><Button variant="outlined" size="small" color="secondary" endIcon={<ArrowDropDownIcon />} aria-haspopup="menu" aria-expanded={!!anchor} onClick={(event) => { event.stopPropagation(); setAnchor(event.currentTarget); }}>{i18nText("ui:m_f938e3d6615be20a94b2")}</Button><Menu anchorEl={anchor} open={!!anchor} onClose={() => setAnchor(null)} onClick={(event) => event.stopPropagation()}>{items.map(item => <MenuItem key={item.key} onClick={() => { setAnchor(null); onSelect(item.href); }}>{item.label}</MenuItem>)}</Menu></>;
}

interface QuickFilter { id: string; label: string; tokens: string[]; title: string; exact?: boolean }

/** Threat-hunting search presets; each toggles its tokens in the search query. */
function QuickFilters({ query, onChange }: { query: string; onChange: (next: string) => void }) {
  const __uiLocale = useUILocale();
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  const filters: QuickFilter[] = [
    { id: 'http', label: i18nText("ui:m_94e3bad4d012da53d8f2"), tokens: ['NONSTANDARD_HTTP'], title: i18nText("ui:m_9c55462f31a780285bfd") },
    { id: 'tor', label: i18nText("ui:m_d40f7db45039b12303c4"), tokens: ['TOR'], title: i18nText("ui:m_544058e75a67ecc59c86") },
    { id: 'socks', label: i18nText("ui:m_a989dfe6d1912f90b8d6"), tokens: ['SOCKS'], title: i18nText("ui:m_13ba9acb454c67b1922f") },
    { id: 'irc', label: i18nText("ui:m_c5faa71c567c7657640c"), tokens: ['IRC'], title: i18nText("ui:m_799b9244e524210047bc") },
    { id: 'telnet', label: i18nText("ui:m_0ff801a6d22d591017a3"), tokens: ['TELNET'], title: i18nText("ui:m_30c9d9dbf97141c6e63c") },
    { id: 'vpn', label: i18nText("ui:m_a19a02718f3abbad7ca4"), tokens: ['OPENVPN', 'WIREGUARD'], title: i18nText("ui:m_2fe97f36af22debd1078") },
    { id: 'mining', label: i18nText("ui:m_41542b497771b413dedf"), tokens: ['MINING', 'STRATUM'], title: i18nText("ui:m_507887dc78ad263a9d40") },
    { id: 'p2p', label: i18nText("ui:m_6b67dbb76130bdd2d7cf"), tokens: ['BITTORRENT'], title: i18nText("ui:m_e6e6091d24a1e0e76824") },
    { id: 'remote', label: i18nText("ui:m_02f22e676b2a4c00cd38"), tokens: ['RDP', 'VNC', 'TEAMVIEWER'], title: i18nText("ui:m_31ff6e5244d1b1f8643a") },
    { id: 'external', label: i18nText("ui:m_c711a1ab4dd36a7ab798"), tokens: ['external'], exact: true, title: i18nText("ui:m_da28f849064a6fc9b4c2") },
    { id: 'database', label: i18nText("ui:m_53354555d5685fa2a921"), tokens: ['MYSQL', 'POSTGRES', 'MONGODB'], title: i18nText("ui:m_da0036a88cfce955b4de") },
  ];
  const active = (filter: QuickFilter) => filter.exact ? query === filter.tokens[0] : filter.tokens.some(token => query.includes(token));
  const toggle = (filter: QuickFilter) => {
    if (filter.exact) return onChange(active(filter) ? '' : filter.tokens[0]);
    if (active(filter)) return onChange(filter.tokens.reduce((next, token) => next.replace(token, ''), query).replace(/\s+/g, ' ').trim());
    onChange([query, ...filter.tokens].filter(Boolean).join(' '));
  };
  const enabled = filters.filter(active);
  return <Box sx={{ display: 'flex', gap: 0.75, flexWrap: 'wrap', alignItems: 'center' }}><Button size="small" variant="outlined" startIcon={<FilterListIcon />} endIcon={<ArrowDropDownIcon />} aria-haspopup="menu" aria-expanded={!!anchor} onClick={(event) => setAnchor(event.currentTarget)}>{i18nText("ui:m_ad32448c432898226600")}</Button><Menu anchorEl={anchor} open={!!anchor} onClose={() => setAnchor(null)}>{filters.map(filter => <Tooltip key={filter.id} title={filter.title} placement="right"><MenuItem selected={active(filter)} onClick={() => toggle(filter)}>{filter.label}</MenuItem></Tooltip>)}</Menu>{enabled.map(filter => <Chip key={filter.id} size="small" label={filter.label} title={filter.title} onDelete={() => toggle(filter)} />)}</Box>;
}
