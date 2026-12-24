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

// API client for Netcap Web UI backend
// This is a copy of the original api.ts file for the netcap-ui package

// Get backend URL - defaults to the origin serving the page.
//
// Resolution order: window.__BACKEND_URL__, then VITE_BACKEND_URL, then the
// current origin.
//
// The default used to be a hardcoded http://localhost:8080, which is wrong for
// every deployment: the same Go server serves this SPA and /api, so a build
// without VITE_BACKEND_URL set produced a bundle that asked localhost:8080 for
// its data. On https://try.netcap.io that surfaced as the app hanging on
// "connecting to backend" with the requests failing mixed-content and CORS
// checks. It went unnoticed because dist/ is gitignored and the deployed bundle
// had been built by hand with the variable set, so the default was never
// exercised until dist was rebuilt.
//
// window.location.origin is correct in all three topologies:
//   - production / container: the Go server serves the SPA and the API
//   - vite dev: the origin is the dev server, whose /api proxy forwards to the
//     backend (see vite.config.ts)
//   - embedded elsewhere: set window.__BACKEND_URL__ or VITE_BACKEND_URL
import { parseRelatedEvidence, type EvidenceSelector, type RelatedEvidence } from './evidenceLinks';
import { translate as i18nText } from "./i18n";
import { localeURL } from "./i18n";
import { scopeCaptureURL, setSelectedSession, type CaptureRef } from './captureSelection';
import type { DisplayChart } from './displayChart';

export async function fetchDisplayChart(src:string,signal:AbortSignal):Promise<DisplayChart|null> {
  const url=new URL(localeURL(src),window.location.href);
  url.searchParams.set('format','display-v1');
  const response=await fetch(url.href,{signal,headers:{Accept:'application/json'}});
  if(response.status===204)return null;
  if(!response.ok){
    const body=await response.text();
    const message=response.headers?.get('content-type')?.includes('application/json') ? JSON.parse(body).error : body;
    throw new Error(message || `Chart request failed (${response.status})`);
  }
  const chart=await response.json();
  if(chart?.version!==1||!Array.isArray(chart.series)||!chart.notes)throw new Error('Invalid display data');
  return chart;
}
import { message, displayError, translate } from "./i18n";
import { formatNumber, formatBytes as formatExactBytes, formatTimestampNs, formatDateTime, formatQuantity } from "./i18n";
import { type MessageText, type UIMessage, messageSource, message as streamMessage, presentationValue } from "./i18n";
import { message as finalCopyMessage } from "./i18n";







export function getBackendUrl(): string {
  // No origin during SSR/static generation. Returning empty makes createApi()
  // hand back its no-op client instead of throwing on window.
  if (typeof window === 'undefined') {
    return '';
  }

  // Allow override via window object (for embedded scenarios)
  const windowWithBackend = window as { __BACKEND_URL__?: string };
  if (windowWithBackend.__BACKEND_URL__) {
    return windowWithBackend.__BACKEND_URL__;
  }

  // Use Vite environment variable if set.
  // import.meta.env is statically replaced by Vite at build time.
  // The cast is needed because this library is built by tsup (no vite/client types).
  const env = (import.meta as unknown as { env?: Record<string, string> }).env;
  if (env?.VITE_BACKEND_URL) {
    return env.VITE_BACKEND_URL;
  }

  return window.location.origin;
}

// Default API_BASE for backwards compatibility (computed once at module load)
const DEFAULT_API_BASE = `${getBackendUrl()}/api`;

/**
 * Create an API client with a specific backend URL.
 * This factory function allows creating API clients that respect the configured backendUrl.
 */
export function createApi(backendUrl: string) {
  if (!backendUrl) {
    return createNoOpApi();
  }
  const apiBase = `${backendUrl}/api`;
  return createApiWithBase(apiBase);
}

/**
 * Creates a no-op API client for SSR.
 * All methods return empty/default values to prevent errors during static generation.
 */
function createNoOpApi(): NetcapApiClient {
  const noOp = () => Promise.reject(displayError(message("ui:m_ba6a4fd269de0156928a")));
  const noOpReturn = <T>(value: T) => () => Promise.resolve(value);
  
  return {
    getStatus: noOpReturn({ isProcessing: false, outputDir: '', inputFiles: [], serverStarted: '', activeInputFile: '', isMultiFile: false, isLiveMode: false }),
    getStats: noOpReturn({ processingStats: {} as ProcessingStats, fileErrors: {} }),
    getAuditStats: noOpReturn({ totalRecords: 0, exploitCount: 0, vulnerabilityCount: 0, secretCount: 0, softwareCount: 0 }),
    getInputFiles: noOpReturn([]),
    getCaptureInventory: <T>(_path: string) => noOp() as Promise<T>,
    getAuditFiles: noOpReturn([]),
    getAuditFilesFiltered: noOpReturn([]),
    getLogFiles: noOpReturn([]),
    getAuditMetadata: noOpReturn({ type: '', version: '', inputSource: '', created: 0, recordCount: 0 }),
    getLogContent: noOpReturn(''),
    getErrorLogContent: noOpReturn(''),
    setActiveDirectory: noOpReturn({ success: false, outputDir: '', activeInputFile: '' }),
    uploadFile: noOp as any,
    getQuota: noOpReturn({ limit: 0, remaining: 0, allowed: false, storage: { current: 0, max: 0, available: 0, percentUsed: 0, unlimited: false } }),
    getSessionStatus: noOpReturn({ sessionId: '', status: '', inputFilename: '' }),
    getProgress: noOpReturn({ sessionId: '', status: '', progressPercent: 0, message: '' }),
    getAllSessions: noOpReturn([]),
    selectSession: noOpReturn(undefined),
    getDatabaseInfo: noOpReturn({ version: '', dbPath: '', configRootPath: '', files: [], totalSize: 0, fileCount: 0 }),
    updateDatabases: noOpReturn({
      success: false,
      started: false,
      message: '',
      download: { state: 'idle' as const, downloaded: 0, total: 0, percent: 0 },
    }),
    getDatabaseStatus: noOpReturn(null),
    setGeoProviders: noOpReturn(null),
    getDatabaseDownloadProgress: noOpReturn(null),
    getVersion: noOpReturn({ version: '', commit: '', gopacketVersion: '' }),
    getDPIInfo: noOpReturn({ enabled: false, hasSupport: false, ndpiVersion: '', libprotoidentVersion: '', goDpiVersion: '', activeModules: [], availableModules: [], moduleProtocols: {}, ndpiProtocolsUrl: '', libprotoidentProtocolsUrl: '' }),
    getDPIPreferences: noOpReturn({ enabledModules: [], lastUpdated: '' }),
    setDPIPreferences: noOpReturn({ success: false, message: '' }),
    getConfig: noOpReturn({ readOnly: true, options: [] }),
    getDebugState: noOpReturn({ enabled: false }),
    setDebugState: noOpReturn({ enabled: false, message: '' }),
    getPayloadState: noOpReturn({ enabled: false }),
    setPayloadState: noOpReturn({ enabled: false, message: '' }),
    getDecoders: noOpReturn({ packet: [], gopacket: [], stream: [], abstract: [] }),
    getHarvesters: noOpReturn({ harvesters: [] }),
    getHarvestersConfig: noOpReturn({ harvesters: [] }),
    saveHarvestersConfig: noOpReturn({ success: false, message: '' }),
    getHarvesterPresets: noOpReturn({ presets: [] }),
    saveHarvesterPreset: noOpReturn({ success: false, message: '' }),
    loadHarvesterPreset: noOpReturn({ success: false, message: '', config: { harvesters: [] } }),
    deleteHarvesterPreset: noOpReturn({ success: false, message: '' }),
    uploadHarvesterPreset: noOpReturn({ success: false, message: '', name: '' }),
    downloadHarvesterPreset: noOp as any,
    getFingerprints: noOpReturn({ fingerprints: [], totalCount: 0, offset: 0, limit: 0, stats: { totalFingerprints: 0, totalOccurrences: 0, countsByType: {} } }),
    getServiceSignatures: async () => { throw displayError(message("ui:m_8e81fb4f839184e34b9e")); },
    getServiceSignatureStatus: async () => { throw displayError(message("ui:m_254f9b980d383dcbbfab")); },
    getDecoderConfig: noOpReturn({ includeDecoders: '', excludeDecoders: '', enabledDecoders: [] }),
    saveDecoderConfig: noOpReturn({ success: false, message: '' }),
    listDecoderConfigs: noOpReturn([]),
    loadDecoderConfig: noOpReturn({ success: false, message: '', config: { includeDecoders: '', excludeDecoders: '', enabledDecoders: [] } }),
    uploadDecoderConfig: noOpReturn({ success: false, message: '', name: '', applied: false }),
    deleteDecoderConfig: noOpReturn({ success: false, message: '' }),
    saveDecoderConfigAs: noOpReturn({ success: false, message: '', name: '' }),
    getDecoderFields: noOpReturn({ decoderName: '', fields: [] }),
    getAllDecoderFields: noOpReturn({}),
    getSystemInfo: noOpReturn({ numCPU: 0, numGoroutine: 0, totalMemory: 0, freeMemory: 0, usedMemory: 0, goos: '', goarch: '' }),
    getBPFInfo: noOpReturn({ currentFilter: '', examples: [], docsUrl: '' }),
    saveBPFConfig: noOpReturn({ success: false, message: '' }),
    streamAuditRecords: () => new EventSource('about:blank'),
    getNetworkInterfaces: noOpReturn([]),
    stopCapture: noOpReturn({ success: false, message: '' }),
    getLiveCaptures: noOpReturn({ captures: [], sessions: [] }),
    stopLiveCapture: noOp,
    followAuditRecords: () => new EventSource('about:blank'),
    getChartData: noOpReturn({ type: '', field: '', interval: '', data: [], count: 0, minValue: 0, maxValue: 0, avgValue: 0 }),
    getChartFields: noOpReturn({ type: '', fields: [], totalFields: 0, filteredCount: 0 }),
    listDashboards: noOpReturn([]),
    getDashboard: noOp as any,
    createDashboard: noOp as any,
    updateDashboard: noOp as any,
    deleteDashboard: noOpReturn(undefined as unknown as void),
    getProtocolHierarchy: noOpReturn({ links: [], nodes: [], stats: {} }),
    reportIssue: noOpReturn({ success: false, issueId: '', message: '', remaining: 0 }),
    getRules: noOpReturn({ rules: [] }),
    getOfflinePacks: noOp,
    getArtifactAnalysis: noOp,
    validateOfflinePack: noOp,
    executeOfflinePack: noOp,
    getOfflineEvaluations: noOp,
    getRule: noOp as any,
    createRule: noOp as any,
    updateRule: noOpReturn({ success: false, message: '' }),
    deleteRule: noOpReturn({ success: false, message: '' }),
    executeRule: noOpReturn({ success: false, message: '', alertsCount: 0, recordsRead: 0, executionTimeMs: 0 }),
    executeAllRules: noOpReturn({ success: false, message: '', totalAlerts: 0, totalRecords: 0, executionTimeMs: 0, ruleResults: [] }),
    getRuleSets: noOpReturn({ ruleSets: [] }),
    updateRuleSet: noOpReturn({ success: false, message: '', rulesAffected: 0 }),
    getInjectionRules: noOpReturn({ rules: [], description: '' }),
    getInjectionRule: noOp as any,
    createInjectionRule: noOp as any,
    updateInjectionRule: noOpReturn({ success: false, message: '' }),
    toggleInjectionRule: noOpReturn({ success: false, message: '', enabled: false }),
    deleteInjectionRule: noOpReturn({ success: false, message: '' }),
    getInjectionEvents: noOpReturn({ events: [], totalCount: 0 }),
    clearInjectionEvents: noOpReturn({ success: false, message: '' }),
    getInjectionStats: noOpReturn({ totalRules: 0, enabledRules: 0, totalEvents: 0, eventsByRule: {}, eventsByResult: {}, eventsByAction: {} }),
    getInjectionActions: noOpReturn({ actions: [] }),
    getAlerts: noOpReturn({ alerts: [], totalCount: 0 }),
    getNetworkDetectionStats: noOpReturn(null),
    getFeatures: noOpReturn({ features: [] }),
    setFeature: noOpReturn({ features: [] }),
    getRelatedEvidence: noOpReturn({ status: 'unavailable', error: translate("ui:m_a3a5fe1e0ac0d4ca4d6f") }),
    getGroupedAlerts: noOpReturn({ groups: [], totalCount: 0, groupCount: 0 }),
    getAlertStats: noOpReturn({ totalAlerts: 0, groupCount: 0, bySeverity: {}, byRule: {}, recentAlerts: [], criticalAlerts: 0, lastUpdate: 0 }),
    clearAlerts: noOpReturn({ success: false, message: '' }),
    resolveAlert: noOpReturn({ success: false, message: '', resolvedAt: 0 }),
    unresolveAlert: noOpReturn({ success: false, message: '' }),
    getExtractedFiles: noOpReturn({ files: [], totalCount: 0, filesDir: '' }),
    downloadExtractedFile: () => '',
    downloadAllExtractedFiles: () => '',
    getExtractedFileContent: noOpReturn({ data: '', offset: 0, size: 0, totalSize: 0, hasMore: false }),
    downloadInputFile: () => '',
    getAuditRecordFields: noOpReturn({ recordType: '', fields: [], helpers: [] }),
    getAuditRecordFieldValues: noOpReturn({ recordType: '', fieldValues: {}, sampleSize: 0, maxPerField: 0, recordsScanned: 0 }),
    getErrorLogs: noOpReturn([]),
    getAggregatedErrors: noOpReturn([]),
    getConnectionConversation: noOpReturn({ srcIP: '', srcPort: '', dstIP: '', dstPort: '', protocol: '', conversationData: '', exists: false, filePath: '', totalSize: 0, chunkSize: 0, offset: 0, hasMore: false }),
    getNetworkConversation: noOpReturn({ srcIP: '', srcPort: '', dstIP: '', dstPort: '', protocol: '', conversationData: '', exists: false, filePath: '', totalSize: 0, chunkSize: 0, offset: 0, hasMore: false }),
    getHostsCount: noOpReturn(0),
    getDevicesCount: noOpReturn(0),
    getConnectionsCount: noOpReturn(0),
    getCertificatesCount: noOpReturn(0),
    getHTTPCount: noOpReturn(0),
    getSecretCount: noOpReturn(0),
    getDomainsCount: noOpReturn(0),
    getFingerprintsCount: noOpReturn(0),
    getSoftwareCount: noOpReturn(0),
    getVulnerabilitiesCount: noOpReturn(0),
    getAuditRecordsCount: noOpReturn(0),
    getServicesCount: noOpReturn(0),
    getLogsCount: noOpReturn(0),
    getMenuCounts: noOpReturn({ hostsCount: 0, devicesCount: 0, connectionsCount: 0, httpCount: 0, certificatesCount: 0, secretCount: 0, domainsCount: 0, fingerprintsCount: 0, softwareCount: 0, vulnerabilitiesCount: 0, auditRecordsCount: 0, servicesCount: 0, logsCount: 0, alertsGroupCount: 0, extractedFilesCount: 0 }),
    reanalyzeFile: noOpReturn({ success: false, message: '' }),
    getYaraStatus: noOpReturn({ available: false, rulesDir: '', enabledRules: 0, totalRules: 0 }),
    getYaraRules: noOpReturn({ rules: [] }),
    uploadYaraRule: noOp as any,
    getYaraRuleContent: noOp as any,
    updateYaraRule: noOpReturn({ message: '' }),
    deleteYaraRule: noOpReturn({ message: '' }),
    scanWithYara: noOpReturn({ results: [], totalFiles: 0, filesScanned: 0, totalMatches: 0, scanTimeMs: 0 }),
    scanFileWithYara: noOp as any,
    getProtoStatus: noOpReturn({ loaded: false, fileCount: 0, messageCount: 0, searchPaths: [], showAlternatives: false, portMappings: [], errors: [], lastCompiled: '' }),
    getProtoMessages: noOpReturn({ messages: [] }),
    addProtoSearchPath: noOpReturn({ success: false, message: '' }),
    removeProtoSearchPath: noOpReturn({ success: false, message: '' }),
    uploadProtoFiles: noOp as any,
    addProtoMapping: noOpReturn({ success: false, message: '' }),
    removeProtoMapping: noOpReturn({ success: false, message: '' }),
    setProtoPreferences: noOpReturn({ success: false, message: '' }),
    recompileProtos: noOpReturn({ success: false, message: '' }),
    formatBytes,
    formatTimestamp,
    formatDuration,
    getBackendUrl,
  } as NetcapApiClient;
}

export interface ProcessingStats {
  currentFile: string;
  fileIndex: number;
  totalFiles: number;
  packetsProcessed: number;
  totalPackets: number;
  progressPercent: number;
  packetsPerSecond: number;
  profilesCount: number;
  servicesCount: number;
  lastUpdate: number;
  // Service mode specific fields
  queueLength?: number;
  jobsScheduled?: number;
  jobsProcessed?: number;
}

export interface FileError {
  inputFile: string;
  error: string;
  timestamp: number;
}

export interface StatsResponse {
  processingStats: ProcessingStats;
  fileErrors: {[key: string]: FileError};
  /** Present while the selected capture is a running live capture. */
  live?: LiveCounters;
}

export interface AuditStatsResponse {
  live?: LiveCounters;
  totalRecords: number;
  exploitCount: number;
  vulnerabilityCount: number;
  secretCount: number;
  softwareCount: number;
}

export interface StatusResponse {
  readOnly?: boolean;
  udpOmittedStreams?: number;
  coverage?: string;
  childAnalysisVersion?: number;
  isProcessing: boolean;
  outputDir: string;
  inputFiles: string[];
  serverStarted: string;
  activeInputFile: string;
  isMultiFile: boolean;
  sessionId?: string;  // Optional, only present in try service mode
  isTryService?: boolean;  // Optional, indicates try service mode
  isServiceMode?: boolean;  // Optional, indicates service mode
  isLiveMode: boolean;  // Whether in live capture mode
  logoSubText?: string;  // Optional, custom label shown below NETCAP logo
}

export interface OfflineSelection { inputFile?: string; sessionId?: string }
export interface ArtifactAnalyzerResult {
  engine: string; state: string; outcome?: string; error?: string; digest: string;
  matches?: string[]; classification?: { Label: string; MimeType: string; Score?: number };
}
export interface ArtifactAnalysisReport {
  analyzers?: ArtifactAnalyzerResult[];
  version: number; runId: string; state: string; error?: string; configDigest: string;
  rejected: number; extractionIssues?: string[];
  results: Record<string, { sha256: string; configDigest: string; analyzers: ArtifactAnalyzerResult[] }>;
}
export interface OfflineRule {
  id: string; name: string; type: 'TCP' | 'UDP' | 'HTTP' | 'DNS'; expression: string;
  enabled: boolean; severity: string; threshold: { count: number; window: string; groupBy: string[] };
}
export interface OfflinePack { format: 'netcap-offline-rules/v1'; rules: OfflineRule[] }
export interface OfflineValidation {
  valid: boolean; errors: { field: string; message: string }[]; pack?: OfflinePack;
}
export interface OfflineReport {
  status: string;
  version?: number; id?: string; runId?: string; error?: string; startedAt?: string; elapsed?: string;
  packDigest?: string; configDigest?: string; inputCanonicalDigest?: string; observationPolicyDigest?: string;
  files?: { name: string; sha256: string; bytes: string }[];
  types?: { type: string; records: string; canonicalBytes: string; missing: boolean; unknownScopes?: string }[];
  rules?: { id: string; type: string; digest: string; enabled: boolean; matches: string; missingGroups: string; alerts: string }[];
  limits?: Record<string, number>; limitations?: string[]; plannedAlerts?: string; committedAlerts?: string;
}
export interface OfflineAlertMetadata {
  version: 1; eventId: string; runId: string; ruleId: string; ruleDigest: string;
  observationPolicyDigest?: string;
  inputCanonicalDigest: string; group: Record<string, string | { type: string; value: string }>; count: number; first: string; last: string; windowNs: string;
  contributors: { file: string; ordinal: string; sha256: string; fileSHA256?: string; timestamp: string }[]; contributorsTruncated: boolean;
}
export interface OfflineExecution { report?: OfflineReport | null; error?: string }
export class OfflineApiError extends Error {
  constructor(public presentation: MessageText, public status: number) { super(messageSource(presentation)); }
}

async function offlineResponse<T>(res: Response): Promise<T> {
  if (!res.ok) throw new OfflineApiError(await describeFailure(res, finalCopyMessage("ui:m_a7411f68baf00963c14a")), res.status);
  return res.json();
}

export interface UploadResponse {
  sessionId?: string;  // Service mode
  status?: string;     // Service mode
  message: string;
  remaining?: number;  // Service mode
  shareUrl?: string;   // Service mode
  // Local mode fields
  success?: boolean;
  filename?: string;
  path?: string;
  size?: number;
  id?: string;  // Local mode: file ID for progress tracking
}

export interface QuotaResponse {
  limit: number;
  remaining: number;
  allowed: boolean;
  storage: {
    current: number;
    max: number;
    available: number;
    percentUsed: number;
    unlimited: boolean;
  };
}

export interface SessionStatus {
  sessionId: string;
  status: string;
  inputFilename: string;
  errorMessage?: string;
  startTime?: string;
}

export interface ProgressInfo {
  sessionId: string;
  status: string;
  progressPercent: number;
  message: string;
  errorMessage?: string;
}

/** Lifecycle of the database download, as opposed to the phase within one. */
export type DatabaseDownloadState = 'idle' | 'running' | 'completed' | 'failed';

/** Phase within a running download. */
export type DatabaseDownloadStage = 'metadata' | 'download' | 'extract' | 'completed';

export interface DatabaseDownloadStatus {
  state: DatabaseDownloadState;
  stage?: DatabaseDownloadStage;
  version?: string;
  downloaded: number;
  total: number;
  percent: number;
  message?: string;
  error?: string;
  startedAt?: number;
  finishedAt?: number;
}

export interface MissingDatabase {
  file: string;
  feature: string;
}

export interface DatabaseStatus {
  geoProviders?: string;
  geoError?: string;
  geoStatus?: Array<{
    name: string; selected: boolean; available: boolean; loaded: boolean;
    cityFile: string; asnFile: string; cityBuild?: string; asnBuild?: string; error?: string;
  }>;
  satisfied: boolean;
  missing: MissingDatabase[];
  databaseDir: string;
  download: DatabaseDownloadStatus;
}

export interface DatabaseUpdateResult {
  success: boolean;
  started: boolean;
  message: string;
  download: DatabaseDownloadStatus;
}

/**
 * Builds a message from a failed response.
 *
 * Reads the body once and tolerates it not being JSON. `await res.json()` on
 * an error path throws a SyntaxError for any handler that answered with
 * http.Error, which emits text/plain — and that replaces the real status with
 * "Unexpected token E in JSON".
 */
async function describeFailure(res: Response, fallback: MessageText): Promise<MessageText> {
  let body = '';
  try {
    body = (await res.text()).trim();
  } catch {
    body = '';
  }

  if (body) {
    try {
      const parsed = JSON.parse(body);
      const localized = presentationValue(parsed, 'message');
      if (localized) return localized;
      const detail = parsed?.error || parsed?.message;
      if (detail) return message('ui:errors.withDetail', { message: fallback, detail: String(detail) });
    } catch {
      return message('ui:errors.withDetail', { message: fallback, detail: body.slice(0, 300) });
    }
  }

  return message("ui:m_674aa55da6193756b47c", { arg0: fallback, arg1: String(res.status) });
}

export interface TrySession {
  sessionId: string;
  ip: string;
  uploadTimestamp: string;
  inputFile: string;
  inputFilename: string;
  inputFileSize: number;
  outputDir: string;
  status: string;
  errorMessage?: string;
  errorLogPath?: string;  // Path to detailed error log file
  startTime?: string;
  completionTime?: string;
  packetsTotal?: number;
  resultsReady: boolean;
  shareUrl: string;
}

export interface FileInfo {
  parentSessionId?: string;
  parentInputFile?: string;
  parentRunId?: string;
  analysisSelector?: string;
  packetSelection?: ChildAnalysisOptions['selection'];
  id: string;  // Unique identifier for the file (used for API calls)
  name: string;
  path: string;
  size: number;
  modifiedTime: number;
  isCompleted: boolean;
  error?: string;
  errorLogPath?: string;  // Path to detailed error log file
  sessionId?: string;  // Optional, only present in try service mode
  // Identifier to pass to getErrorLogContent. Present in both service mode
  // (the session id) and local mode (the file id). Use this rather than
  // sessionId, which local mode never sets.
  errorLogId?: string;
  bpfFilter?: string;  // Optional, BPF filter applied during capture
  processingTime?: number;  // Optional, processing duration in seconds
  hash?: string;  // Optional, SHA256 hash of the file
  hasReportedIssue?: boolean;  // Optional, whether an issue has been reported for this file
  coverage?: string;
  /** "live-retained-segments" for owned live captures. */
  sourceKind?: string;
  /** True while the live capture writing this source is running. */
  live?: boolean;
  captureInterface?: string;
  /** Continuous capture owning this part, and its 1-based part number. */
  liveSession?: string;
  livePart?: number;
}

/** Checkpoint counters of a running live capture. */
export interface LiveCounters {
  packets: number;
  admittedPackets: number;
  kernelDrops?: number;
  capturedBytes: number;
  firstNs?: number;
  lastNs?: number;
  packetsPerSecond: number;
  recordCounts?: Record<string, number>;
  warning?: string;
  coverage?: string;
}

export interface LiveCapturePart {
  session_id: string;
  interface: string;
  inputFile: string;
  completed: boolean;
  stopping: boolean;
  error?: string;
  warning?: string;
  coverage?: string;
  started_at?: string;
  continuous?: boolean;
  liveSession?: string;
  part?: number;
  packets?: number;
  drops?: number;
  bytes?: number;
  pps?: number;
  recordCounts?: Record<string, number>;
}

export interface LiveCaptureSession {
  session_id: string;
  interface: string;
  continuous: boolean;
  started_at?: string;
  partMinutes?: number;
  partMB?: number;
  totalMB?: number;
  stopping: boolean;
  completed: boolean;
  error?: string;
  deletedParts?: number;
  currentPart?: string;
  parts: LiveCapturePart[];
}

export interface LiveCaptureListing {
  capture?: LiveCapturePart | null;
  captures?: LiveCapturePart[];
  sessions?: LiveCaptureSession[];
  is_live_mode?: boolean;
}

export interface AuditFollowOptions {
  filter?: string;
  communityIds?: readonly string[];
  /** Resume after this cursor; without one the stream starts at the newest committed record. */
  cursor?: string;
}

export interface ChildAnalysisOptions {
  runId?: string;
  selection?: {
    version: 1;
    sourceSHA256: string;
    bpf: string;
    startNs?: string;
    endNs?: string;
    maxPackets?: number;
    maxOutputBytes?: string;
  };
}

export interface ExtractedFileInfo {
  /** Captures the row came from, in multi-capture responses. */
  captures?: CaptureRef[];
  occurrences?: { name: string; timestampNs: string; communityId: string; connectionUid: string; protocol: string; parentFileId: string; flowDirection: string }[];
  occurrencesCapped?: boolean;
  sha256?: string;
  isComplete?: boolean;
  completenessReason?: string;
  name: string;
  originalName?: string; // Original filename from network traffic (File.Name)
  path: string;
  fullPath: string;
  size: number;
  modifiedTime: number;
  mimeType: string;
  hash?: string;     // SHA256 hash from File audit record
  protocol?: string; // Protocol used for file transfer (HTTP, FTP, SMB, SMTP, IRC)
  // Security indicators from File audit record
  entropy?: number;
  typeMismatch?: boolean;
  isPEExecutable?: boolean;
  isELFExecutable?: boolean;
  isMachO?: boolean;
  hasEmbeddedScript?: boolean;
  isPasswordProtected?: boolean;
  isKnownMalware?: boolean;
  threatName?: string;
  trueFileType?: string;
  contentType?: string;
  // YARA matches
  yaraMatches?: string[];
  // AI-based file type classification (Magika)
  magikaLabel?: string;
  magikaMimeType?: string;
  magikaGroup?: string;
  magikaDescription?: string;
  magikaIsText?: boolean;
}

export interface ExtractedFilesResponse {
  partialMetadata?: boolean;
  files: ExtractedFileInfo[];
  totalCount: number;
  filesDir: string;
}

// YARA scanning types
export interface YaraRuleInfo {
  name: string;
  filename: string;
  size: number;
  enabled: boolean;
  modifiedAt: number;
  ruleCount: number;
  description: string;
}

export interface YaraScanResult {
  state?: string; outcome?: string; error?: string;
  filePath: string;
  fileName: string;
  matches: string[];
  scanTimeMs: number;
  capture?: CaptureRef;
  captures?: CaptureRef[];
}

export interface YaraScanResponse {
  state?: string; failed?: number;
  results: YaraScanResult[];
  totalFiles: number;
  filesScanned: number;
  totalMatches: number;
  scanTimeMs: number;
  captures?: CaptureRef[];
}

export interface YaraStatusResponse {
  available: boolean;
  rulesDir: string;
  enabledRules: number;
  totalRules: number;
}

// Protobuf Schema types
export interface ProtoStatusResponse {
  loaded: boolean;
  fileCount: number;
  messageCount: number;
  searchPaths: string[];
  showAlternatives: boolean;
  portMappings: ProtoPortMapping[];
  errors: string[];
  lastCompiled: string;
}

export interface ProtoPortMapping {
  port: number;
  messageType: string;
}

export interface ProtoFieldInfo {
  name: string;
  number: number;
  type: string;
  label: string;
  typeName?: string;
  enumValues?: { name: string; number: number }[];
}

export interface ProtoMessageInfo {
  fullName: string;
  package: string;
  name: string;
  protoFile: string;
  fields: ProtoFieldInfo[];
}

export interface ProtoMessagesResponse {
  messages: ProtoMessageInfo[];
}

export interface ProtoMutationResponse {
  success: boolean;
  message: string;
  status?: ProtoStatusResponse;
  uploadedFiles?: string[];
}

export interface ExtractedFileContentResponse {
  data: string;      // Hex-encoded binary data
  offset: number;    // Current offset in file
  size: number;      // Size of data returned
  totalSize: number; // Total size of file
  hasMore: boolean;  // Whether there's more data after this chunk
}

export interface ErrorLogInfo {
  sessionId?: string;          // Service mode
  inputFile?: string;           // Local mode
  inputFilename: string;
  inputFileSize: number;
  errorCount: number;
  errorLogPath: string;
  outputDir: string;
}

export interface AggregatedError {
  errorMessage: string;
  count: number;
  firstSeen: string;
}

export interface AuditFileInfo extends FileInfo {
  type: string;
  recordCount?: number;
  layer: string;
}

export interface FilteredAuditFileInfo extends AuditFileInfo {
  filteredCount: number;
}

export interface AuditMetadata {
  type: string;
  version: string;
  inputSource: string;
  created: number;
  recordCount: number;
}

export interface DBFileInfo {
  name: string;
  path: string;
  size: number;
  type: string;
  modifiedTime: number;
}

export interface DatabaseInfo {
  version: string;
  dbPath: string;
  configRootPath: string;
  files: DBFileInfo[];
  totalSize: number;
  fileCount: number;
}

export interface VersionInfo {
  version: string;
  commit: string;
  gopacketVersion: string;
}

export interface DPIInfo {
  enabled: boolean;
  hasSupport: boolean;
  ndpiVersion: string;
  libprotoidentVersion: string;
  goDpiVersion: string;
  activeModules: string[];
  availableModules: string[];
  moduleProtocols: Record<string, string[]>; // New: protocols supported by each module
  ndpiProtocolsUrl: string;
  libprotoidentProtocolsUrl: string;
}

export interface UserDPIPreferences {
  enabledModules: string[];
  lastUpdated: string;
}

export interface ConfigOption {
  name: string;
  labelI18n?: UIMessage;
  value: unknown;
  default: unknown;
  type: string;
  description: string;
  category: string;
  descriptionI18n?: UIMessage;
  categoryI18n?: UIMessage;
  isEditable: boolean;
}

export interface ConfigResponse {
  readOnly: boolean;
  isServiceMode?: boolean;
  sessionId?: string;
  sessionSpecific?: boolean;
  options: ConfigOption[];
}

export interface DecoderInfo {
  name: string;
  description: string;
  type: string;
  layer?: string;
  port?: number;
  enabled: boolean;
}

export interface DecodersResponse {
  packet: DecoderInfo[];
  gopacket: DecoderInfo[];
  stream: DecoderInfo[];
  abstract: DecoderInfo[];
}

export interface DecoderConfig {
  includeDecoders: string;
  excludeDecoders: string;
  enabledDecoders: string[];
}

export interface DecoderConfigFile {
  name: string;
  path: string;
  modifiedTime: number;
  size: number;
}

export interface FieldInfo {
  name: string;
  type: string;
  description?: string;
}

export interface DecoderFieldsResponse {
  decoderName: string;
  fields: FieldInfo[];
}

export interface AllDecoderFieldsResponse {
  [decoderName: string]: FieldInfo[];
}

export interface HarvesterInfo {
  name: string;
  description: string;
  ports: number[];
}

export interface HarvestersResponse {
  harvesters: HarvesterInfo[];
}

export interface HarvesterConfigItem {
  name: string;
  description?: string;
  enabled: boolean;
  ports: number[];
  parameters?: { [key: string]: any };
}

export interface CustomHarvesterConfig {
  name: string;
  description?: string;
  enabled: boolean;
  ports: number[];
  regex: string;
  parameters?: { [key: string]: any };
}

export interface HarvestersConfig {
  harvesters: HarvesterConfigItem[];
  custom_harvesters?: CustomHarvesterConfig[];
}

export interface HarvesterPresetInfo {
  name: string;
  description: string;
  created_at: string;
  modified_at: string;
  harvester_count: number;
}

export interface HarvesterPresetListResponse {
  presets: HarvesterPresetInfo[];
}

export interface ServiceSignatureRule {
  id: string;
  protocol: string;
  transport: string;
  direction: string;
  kind: string;
  provenance: { url: string; section: string }[];
}

export interface ServiceSignatureCatalogue {
  format: 'netcap-service-signatures';
  schema_version: 1;
  rules: ServiceSignatureRule[];
}

export interface ServiceSignatureInventory {
  format: 'netcap-service-signature-inventory';
  schema_version: 1;
  scope: 'capture' | 'catalogue-on-disk';
  state: string;
  source: string;
  source_sha256?: string;
  checked_at: string;
  degraded: boolean;
  warning?: string;
  rule_count: number;
  protocols: string[];
  catalogue?: ServiceSignatureCatalogue;
  limitations: string[];
}

export interface ServiceSignaturesResponse {
  catalogue: ServiceSignatureCatalogue;
  inventory: ServiceSignatureInventory;
  source: string;
  degraded: boolean;
  warning?: string;
}

export interface FingerprintSummary {
  /** Captures the row came from, in multi-capture responses. */
  captures?: CaptureRef[];
  fingerprint: string;
  type: string;
  count: number;
  hosts: string[];
  hostsTotal: number;
  hostsTruncated: boolean;
  description: string;
  firstSeen: number;
  lastSeen: number;
  communityIds: string[];
  communityIdsTotal: number;
  communityIdsTruncated: boolean;
}

export interface FingerprintsStats {
  totalFingerprints: number;
  totalOccurrences: number;
  countsByType: Record<string, number>;
}

export interface FingerprintsResponse {
  partial?: boolean;
  fingerprints: FingerprintSummary[];
  totalCount: number;
  offset: number;
  limit: number;
  stats: FingerprintsStats;
}

export interface SystemInfo {
  numCPU: number;
  numGoroutine: number;
  totalMemory: number;
  freeMemory: number;
  usedMemory: number;
  goos: string;
  goarch: string;
}

export interface NetworkInterfaceInfo {
  index: number;
  name: string;
  flags: string;
  hardwareAddr: string;
  mtu: number;
  addrs: string[];
}

export interface BPFExample {
  name: string;
  filter: string;
  description: string;
}

export interface BPFInfoResponse {
  currentFilter: string;
  examples: BPFExample[];
  docsUrl: string;
}

export interface BPFConfig {
  filter: string;
}

export interface ChartDataPoint {
  timestamp: number;
  value: number;
}

export interface ChartDataResponse {
  type: string;
  field: string;
  interval: string;
  data: ChartDataPoint[];
  count: number;
  minValue: number;
  maxValue: number;
  avgValue: number;
}

export interface ChartFieldInfo {
  name: string;
  type: string;
  description: string;
  typeI18n?: UIMessage;
  descriptionI18n?: UIMessage;
}

export interface ChartFieldsResponse {
  type: string;
  fields: ChartFieldInfo[];
  totalFields: number;   // Total possible fields including empty ones
  filteredCount: number; // Number of fields filtered out due to no data
}

export interface DashboardChartLayout {
  x: number;
  y: number;
  w: number;
  h: number;
}

export interface DashboardChart {
  id: string;
  title: string;
  /** Optional human-readable explanation of what the chart shows. */
  description?: string;
  auditType: string;
  field: string;
  chartType: string;
  interval?: string;
  showLegend: boolean;
  maxDataPoints?: number;
  layout: DashboardChartLayout;
}

export interface Dashboard {
  id: string;
  name: string;
  description?: string;
  charts: DashboardChart[];
  gridCols: number;
  rowHeight: number;
  createdAt: number;
  updatedAt: number;
  builtin?: boolean;
}

export type DashboardCreateInput = Omit<Dashboard, 'id' | 'createdAt' | 'updatedAt' | 'builtin'>;

export interface SankeyLink {
  source: string;
  target: string;
  value: number;
}

export interface ProtocolStats {
  count: number;
  bytes: number;
  layer: string;
}

export interface ProtocolHierarchyResponse {
  links: SankeyLink[];
  nodes: string[];
  stats: Record<string, ProtocolStats>;
}

export interface ReportIssueRequest {
  sessionId: string;
  description: string;
}

export interface ReportIssueResponse {
  success: boolean;
  issueId: string;
  message: string;
  remaining: number;
}

// Response action configuration for firewall rules
export interface ResponseAction {
  type: 'iptables_block' | 'iptables_reject' | 'iptables_rate_limit' | 'iptables_log';
  config?: {
    target?: 'source' | 'destination';
    duration?: string | number;
    prefix?: string;
    rate?: string;
    burst?: number;
  };
  enabled?: boolean;
}

export interface Rule {
  id: string;
  name: string;
  description: string;
  type: string;
  expression: string;
  severity: string;
  mitre: string[];
  tags: string[];
  enabled: boolean;
  threshold?: number;
  thresholdWindow?: number;
  distinctField?: string;
  distinctThreshold?: number;
  /** Read-only: thresholds count per distinct value of these fields. */
  groupBy?: string[];
  executionTimeMs?: number;
  lastExecuted?: number;
  actions?: ResponseAction[];
}

export interface RulesResponse {
  rules: Rule[];
}

export interface RuleCaptureResult {
  capture: CaptureRef;
  success: boolean;
  alertsCount: number;
  recordsRead: number;
  executionTimeMs: number;
  error?: string;
  ruleResults?: Array<{
    ruleName: string;
    alertsCount: number;
    recordsRead: number;
    success: boolean;
    error?: string;
    executionTimeMs: number;
  }>;
}

export interface CreateRuleRequest {
  name: string;
  description: string;
  type: string;
  expression: string;
  severity: string;
  mitre: string[];
  tags: string[];
  enabled: boolean;
  threshold?: number;
  thresholdWindow?: number;
  distinctField?: string;
  distinctThreshold?: number;
  actions?: ResponseAction[];
}

export interface UpdateRuleRequest {
  name: string;
  description: string;
  type: string;
  expression: string;
  severity: string;
  mitre: string[];
  tags: string[];
  enabled: boolean;
  threshold?: number;
  thresholdWindow?: number;
  distinctField?: string;
  distinctThreshold?: number;
  actions?: ResponseAction[];
}

export interface RuleSet {
  name: string;
  filename: string;
  ruleCount: number;
  enabled: boolean;
  description: string;
  isEmbedded: boolean;
  isOverridden: boolean;
}

export interface RuleSetsResponse {
  ruleSets: RuleSet[];
}

export interface UpdateRuleSetRequest {
  enabled: boolean;
}

export interface Alert {
  deviceMAC?: string;
  srcPort?: string;
  dstPort?: string;
  domain?: string;
  timestamp: number;
  name: string;
  description: string;
  ruleName: string;
  recordType: string;
  severity: string;
  tags: string[];
  mitre: string;
  srcIP: string;
  dstIP: string;
  matchedRecord: string;
  ruleExpression: string;
  threshold: number;
  thresholdWindow: number;
  resolved: boolean;
  resolvedAt?: number;
  alertId: string;
  kind?: 'finding' | 'inventory';
  groupedEvaluation?: OfflineAlertMetadata;
  count?: number;
  firstSeenNs?: string;
  lastSeenNs?: string;
  aggregateKey?: string;
  examples?: string[];
}

export interface AlertsResponse {
  alerts: Alert[];
  totalCount: number;
  skippedOversizedAlerts?: number;
}
export interface FeatureState { name: string; title: string; titleI18n?: UIMessage; description: string; descriptionI18n?: UIMessage; scope: 'query' | 'capture'; scopeI18n?: UIMessage; flag: string; env: string; enabled: boolean }
export interface FeaturesResponse { features: FeatureState[] }
export type RelatedEvidenceResponse =
  | { status: 'ok'; result: RelatedEvidence }
  | { status: 'disabled' | 'not-found' | 'unavailable'; error: string };

export interface NetworkDetectionStats { schema: number; active: boolean; events: number; alerts: number; overflow: number; late: number; streamGaps: number; keys: number; flows: number; indicators: number; error?: string }

export interface GroupedAlert {
  /** Captures the row came from, in multi-capture responses. */
  captures?: CaptureRef[];
  displayName?: string;
  ruleName: string;
  description: string;
  severity: string;
  recordType: string;
  tags: string[];
  mitre: string;
  ruleExpression: string;
  threshold: number;
  thresholdWindow: number;
  count: number;
  firstSeen: number;
  lastSeen: number;
  uniqueSrcIPs: string[];
  uniqueDstIPs: string[];
  uniqueSrcPorts: string[];
  uniqueDstPorts: string[];
  sampleAlerts: Alert[];
  resolved: boolean;
  resolvedCount: number;
  groupId: string;
  uniqueValuesTruncated?: boolean;
}

export interface GroupedAlertsResponse {
  groups: GroupedAlert[];
  totalCount: number;
  groupCount: number;
  skippedOversizedAlerts?: number;
}

export interface AlertStatsResponse {
  totalAlerts: number;
  groupCount: number;
  bySeverity: Record<string, number>;
  byRule: Record<string, number>;
  recentAlerts: Alert[];
  criticalAlerts: number;
  lastUpdate: number;
  byKind?: Record<string, number>;
}

export interface FieldsResponse {
  recordType: string;
  fields: FieldInfo[];
  helpers: string[];
}

export interface FieldValuesResponse {
  recordType: string;
  fieldValues: Record<string, string[]>;
  sampleSize: number;
  maxPerField: number;
  recordsScanned: number;
}

// Injection Rules Types
export interface InjectionRule {
  id: string;
  name: string;
  description: string;
  type: string;
  expression: string;
  action: string;
  actionConfig?: Record<string, unknown>;
  enabled: boolean;
  priority: number;
  stopOnMatch: boolean;
  tags: string[];
}

export interface InjectionRulesResponse {
  rules: InjectionRule[];
  description: string;
}

export interface CreateInjectionRuleRequest {
  name: string;
  description: string;
  type: string;
  expression: string;
  action: string;
  actionConfig?: Record<string, unknown>;
  enabled: boolean;
  priority?: number;
  stopOnMatch?: boolean;
  tags?: string[];
}

export interface UpdateInjectionRuleRequest {
  name: string;
  description: string;
  type: string;
  expression: string;
  action: string;
  actionConfig?: Record<string, unknown>;
  enabled: boolean;
  priority?: number;
  stopOnMatch?: boolean;
  tags?: string[];
}

export interface InjectionEvent {
  id: string;
  timestamp: number;
  ruleName: string;
  ruleAction: string;
  recordType: string;
  srcIP?: string;
  dstIP?: string;
  srcPort?: number;
  dstPort?: number;
  result: string;
  error?: string;
  actionData?: Record<string, unknown>;
}

export interface InjectionEventsResponse {
  events: InjectionEvent[];
  totalCount: number;
}

export interface InjectionStatsResponse {
  totalRules: number;
  enabledRules: number;
  totalEvents: number;
  eventsByRule: Record<string, number>;
  eventsByResult: Record<string, number>;
  eventsByAction: Record<string, number>;
  lastEventTime?: number;
}

export interface InjectionActionConfig {
  name: string;
  type: string;
  label: string;
  required?: string;
  options?: string;
}

export interface InjectionAction {
  value: string;
  label: string;
  description: string;
  category: string;
  configFields?: InjectionActionConfig[];
}

export interface ConversationData {
  directions?: { direction: 'client' | 'server'; length: number }[];
  srcIP: string;
  srcPort: string;
  dstIP: string;
  dstPort: string;
  protocol: string;
  conversationData: string; // base64-encoded chunk
  exists: boolean;
  filePath: string;
  totalSize: number;  // Total file size in bytes
  chunkSize: number;  // Size of this chunk
  offset: number;     // Current offset
  hasMore: boolean;   // Whether there's more data
  errorMessage?: string;
}

export interface MenuCountsResponse {
  hostsCount: number;
  devicesCount: number;
  connectionsCount: number;
  httpCount: number;
  certificatesCount: number;
  secretCount: number;
  domainsCount: number;
  fingerprintsCount: number;
  softwareCount: number;
  vulnerabilitiesCount: number;
  auditRecordsCount: number;
  servicesCount: number;
  logsCount: number;
  alertsGroupCount: number;
  extractedFilesCount: number;
}

// DashboardApiError exposes the HTTP status alongside the error message so UI
// can branch on cases like "no output directory selected" (503) or "not found"
// (404) without parsing strings.
export class DashboardApiError extends Error {
  status: number;
  noOutputDir: boolean;
  notFound: boolean;
  constructor(status: number, message: string) {
    super(message);
    this.name = 'DashboardApiError';
    this.status = status;
    this.noOutputDir = status === 503;
    this.notFound = status === 404;
  }
}

// dashboardError builds a DashboardApiError from a non-OK Response, preferring
// the server-provided body for diagnostic detail.
async function dashboardError(res: Response, fallback: string): Promise<DashboardApiError> {
  let body = '';
  try {
    body = (await res.text()).trim();
  } catch {
    // ignore — body may be empty
  }
  if (res.status === 503) {
    return new DashboardApiError(res.status, body || i18nText("ui:m_7cc17cecd8c8ee5b8ee0"));
  }
  if (res.status === 404) {
    return new DashboardApiError(res.status, body || i18nText("ui:m_2bef791f2badac4496ef"));
  }
  return new DashboardApiError(res.status, body || i18nText("ui:m_674aa55da6193756b47c", { arg0: fallback, arg1: res.status }));
}

// Internal function to create API client with a specific base URL
// Note: Return type is inferred to avoid circular reference
function createApiWithBase(apiBase: string, captureId?: string) {
  const fetch: typeof globalThis.fetch = async (input, init) => {
    const own = typeof input === 'string' && input.startsWith(apiBase);
    const res = await globalThis.fetch(own ? localeURL(scopeCaptureURL(input, captureId)) : input, init);
    if (own && res.status === 409) await throwIfSingleCaptureRequired(res);
    return res;
  };

  const client = {
  async getStatus(): Promise<StatusResponse> {
    const res = await fetch(`${apiBase}/status`);
    if (!res.ok) throw displayError(message("ui:m_c456fcff5e850117bcca"));
    return res.json();
  },

  async getStats(): Promise<StatsResponse> {
    const res = await fetch(`${apiBase}/stats`);
    if (!res.ok) throw displayError(message("ui:m_9583324527855bbad88e"));
    return res.json();
  },

  async getAuditStats(scope?: string): Promise<AuditStatsResponse> {
    const url = scope ? `${apiBase}/audit-stats?scope=${encodeURIComponent(scope)}` : `${apiBase}/audit-stats`;
    const res = await fetch(url);
    if (!res.ok) throw displayError(message("ui:m_4ca55a4cae5b09edf9fe"));
    return res.json();
  },

  async getInputFiles(): Promise<FileInfo[]> {
    const res = await fetch(`${apiBase}/files/input`);
    if (!res.ok) throw displayError(message("ui:m_5a46c6d5b79735ad2235"));
    return res.json();
  },

  async getCaptureInventory<T>(path: string): Promise<T> {
    const res = await fetch(`${apiBase}/${path}`);
    if (!res.ok) throw displayError(await describeFailure(res, res.statusText || `HTTP ${res.status}`));
    return res.json();
  },

  async getAuditFiles(scope?: string): Promise<AuditFileInfo[]> {
    const url = scope ? `${apiBase}/files/audit?scope=${encodeURIComponent(scope)}` : `${apiBase}/files/audit`;
    const res = await fetch(url);
    if (!res.ok) throw displayError(message("ui:m_4d4f6b72a9a5ca5ac0b8"));
    return res.json();
  },

  async getAuditFilesFiltered(communityIds: string[]): Promise<FilteredAuditFileInfo[]> {
    const params = new URLSearchParams();
    if (communityIds.length > 0) {
      params.set('communityIds', communityIds.join(','));
    }
    const res = await fetch(`${apiBase}/files/audit/filtered?${params.toString()}`);
    if (!res.ok) throw displayError(message("ui:m_7a8c9a8dce457404963e"));
    return res.json();
  },

  async getLogFiles(scope?: string): Promise<FileInfo[]> {
    const res = await fetch(`${apiBase}/files/logs${scope ? `?scope=${encodeURIComponent(scope)}` : ''}`);
    if (!res.ok) throw displayError(message("ui:m_b75ea1f689a7dfa5a503"));
    return res.json();
  },

  async getAuditMetadata(type: string): Promise<AuditMetadata> {
    const res = await fetch(`${apiBase}/audit/${type}/meta`);
    if (!res.ok) throw displayError(message("ui:m_f8c75f9e34c66736fdb6"));
    return res.json();
  },

  async getLogContent(name: string): Promise<string> {
    const res = await fetch(`${apiBase}/logs/${name}`);
    if (!res.ok) throw displayError(message("ui:m_9cef4f32963e7bc81912"));
    return res.text();
  },

  async getErrorLogContent(sessionId: string): Promise<string> {
    // Fetch error log content for a specific session by its session ID
    const res = await fetch(`${apiBase}/error-log/${sessionId}`);
    if (!res.ok) throw displayError(message("ui:m_b95ababfddea3ee87ad4"));
    return res.text();
  },

  async setActiveDirectory(inputFile: string): Promise<{success: boolean; outputDir: string; activeInputFile: string; sessionId?: string}> {
    const res = await fetch(`${apiBase}/set-directory`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ inputFile }),
    });
    if (!res.ok) throw displayError(message("ui:m_88e6c716a086cdc4ff44"));
    const result = await res.json();
    if (result.sessionId) setSelectedSession(result.sessionId);
    return result;
  },

  async uploadFile(file: File): Promise<UploadResponse> {
    const formData = new FormData();
    formData.append('file', file);

    const res = await fetch(`${apiBase}/upload`, {
      method: 'POST',
      body: formData,
    });

    if (!res.ok) {
      const error = await res.json();
      throw displayError(error.error || error.message || message("ui:m_f8e877c74c2b6062c4cd"));
    }

    return res.json();
  },

  async getQuota(): Promise<QuotaResponse> {
    const res = await fetch(`${apiBase}/quota`);
    if (!res.ok) throw displayError(message("ui:m_81de0bbc0580ef1ca18d"));
    return res.json();
  },

  async getSessionStatus(sessionId: string): Promise<SessionStatus> {
    const res = await fetch(`${apiBase}/status/${sessionId}`);
    if (!res.ok) throw displayError(message("ui:m_f0c5f6d2688ba6e0933a"));
    return res.json();
  },

  async getProgress(sessionId: string): Promise<ProgressInfo> {
    const res = await fetch(`${apiBase}/progress/${sessionId}`);
    if (!res.ok) throw displayError(message("ui:m_a1f9563b9c5ddb2c9439"));
    return res.json();
  },

  async getAllSessions(): Promise<TrySession[]> {
    const res = await fetch(`${apiBase}/try/sessions`);
    if (!res.ok) throw displayError(message("ui:m_659829180dc12a85ba1c"));
    const data = await res.json();
    // Backend returns {sessions: [...]} so we need to extract the array
    return data.sessions || [];
  },

  async selectSession(sessionId: string): Promise<void> {
    const res = await fetch(`${apiBase}/try/session/${encodeURIComponent(sessionId)}`, {
      method: 'GET',
    });
    if (!res.ok) throw displayError(message("ui:m_6c643fdce05e526b754d"));
    setSelectedSession(sessionId);
  },

  async getDatabaseInfo(): Promise<DatabaseInfo> {
    const res = await fetch(`${apiBase}/dbs`);
    if (!res.ok) throw displayError(message("removed:m_ce77243d86e32a09c2eb"));
    return res.json();
  },

  async updateDatabases(): Promise<DatabaseUpdateResult> {
    const res = await fetch(`${apiBase}/dbs/update`, {
      method: 'POST',
    });
    if (!res.ok) {
      throw displayError(await describeFailure(res, message("removed:m_1403a68b046a74d00dd3")));
    }
    return res.json();
  },

  // getDatabaseStatus reports which required databases are missing.
  //
  // The endpoint only exists in the direct edition; the App Store build runs
  // the collector in-process with geolocation off and needs no download. A 404
  // is therefore "nothing is required here", not a failure, and must not
  // surface a banner asking for a download that build cannot perform.
  async getDatabaseStatus(): Promise<DatabaseStatus | null> {
    const res = await fetch(`${apiBase}/dbs/status`);
    if (res.status === 404) return null;
    if (!res.ok) {
      throw displayError(await describeFailure(res, message("removed:m_2bbb75b76f42258c228f")));
    }
    return res.json();
  },

  async setGeoProviders(providers: string): Promise<DatabaseStatus | null> {
    const res = await fetch(`${apiBase}/dbs/geoip`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ providers }),
    });
    if (!res.ok) throw displayError(await describeFailure(res, message("removed:m_eefd195dde00c0ee71c8")));
    return res.json();
  },

  async getDatabaseDownloadProgress(): Promise<DatabaseDownloadStatus | null> {
    const res = await fetch(`${apiBase}/dbs/update/progress`);
    if (res.status === 404) return null;
    if (!res.ok) {
      throw displayError(await describeFailure(res, message("removed:m_52f46214e954cf2eedd4")));
    }
    return res.json();
  },

  async getVersion(): Promise<VersionInfo> {
    const res = await fetch(`${apiBase}/version`);
    if (!res.ok) throw displayError(message("ui:m_de31dc7a573fee081734"));
    return res.json();
  },

  async getDPIInfo(): Promise<DPIInfo> {
    const res = await fetch(`${apiBase}/dpi`);
    if (!res.ok) throw displayError(message("removed:m_b05a727d36bea4d9bffa"));
    return res.json();
  },

  async getDPIPreferences(): Promise<UserDPIPreferences> {
    const res = await fetch(`${apiBase}/dpi/preferences`);
    if (!res.ok) throw displayError(message("removed:m_249cbeafc7a2bcc2870b"));
    return res.json();
  },

  async setDPIPreferences(enabledModules: string[]): Promise<{success: boolean; message: string}> {
    const res = await fetch(`${apiBase}/dpi/preferences`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ enabledModules }),
    });
    if (!res.ok) {
      const error = await res.json();
      throw displayError(error.message || message("removed:m_887804dcc3fd62540759"));
    }
    return res.json();
  },

  async getConfig(): Promise<ConfigResponse> {
    const res = await fetch(`${apiBase}/config`);
    if (!res.ok) throw displayError(message("ui:m_ba91b5606ff9ccea1d18"));
    return res.json();
  },

  async getDebugState(): Promise<{enabled: boolean}> {
    const res = await fetch(`${apiBase}/config/debug`);
    if (!res.ok) throw displayError(message("ui:m_f91e72dd5ac32a649af1"));
    return res.json();
  },

  async setDebugState(enabled: boolean): Promise<{enabled: boolean; message: string}> {
    const res = await fetch(`${apiBase}/config/debug`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled }),
    });
    if (!res.ok) throw displayError(message("ui:m_528ea2b91ebefc877c4c"));
    return res.json();
  },

  async getPayloadState(): Promise<{enabled: boolean}> {
    const res = await fetch(`${apiBase}/config/payload`);
    if (!res.ok) throw displayError(message("ui:m_0f92af69c1255b0c0d68"));
    return res.json();
  },

  async setPayloadState(enabled: boolean): Promise<{enabled: boolean; message: string}> {
    const res = await fetch(`${apiBase}/config/payload`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled }),
    });
    if (!res.ok) throw displayError(message("ui:m_fb5e930adc05cdea7013"));
    return res.json();
  },

  async getDecoders(): Promise<DecodersResponse> {
    const res = await fetch(`${apiBase}/decoders`);
    if (!res.ok) throw displayError(message("ui:m_8c1c760765542e33f39a"));
    return res.json();
  },

  async getHarvesters(): Promise<HarvestersResponse> {
    const res = await fetch(`${apiBase}/harvesters`);
    if (!res.ok) throw displayError(message("ui:m_062b46a778fd43b779b9"));
    return res.json();
  },

  async getHarvestersConfig(): Promise<HarvestersConfig> {
    const res = await fetch(`${apiBase}/harvesters/config`);
    if (!res.ok) throw displayError(message("ui:m_877da7f0c2d312ff8182"));
    return res.json();
  },

  async saveHarvestersConfig(config: HarvestersConfig): Promise<{success: boolean; message: string}> {
    const res = await fetch(`${apiBase}/harvesters/config`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(config),
    });
    if (!res.ok) throw displayError(message("ui:m_77bf0ddd1b39499bb19d"));
    return res.json();
  },

  async getHarvesterPresets(): Promise<HarvesterPresetListResponse> {
    const res = await fetch(`${apiBase}/harvesters/presets`);
    if (!res.ok) throw displayError(message("ui:m_d1a22c5972b5d8987d48"));
    return res.json();
  },

  async saveHarvesterPreset(name: string, config: HarvestersConfig): Promise<{success: boolean; message: string}> {
    const res = await fetch(`${apiBase}/harvesters/presets/save`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, config }),
    });
    if (!res.ok) throw displayError(message("ui:m_86cb1da00e2028a79f9f"));
    return res.json();
  },

  async loadHarvesterPreset(name: string): Promise<{success: boolean; message: string; config: HarvestersConfig}> {
    const res = await fetch(`${apiBase}/harvesters/presets/load`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name }),
    });
    if (!res.ok) throw displayError(message("ui:m_5b1d7e2c8b928ae6eb7c"));
    return res.json();
  },

  async deleteHarvesterPreset(name: string): Promise<{success: boolean; message: string}> {
    const res = await fetch(`${apiBase}/harvesters/presets/delete`, {
      method: 'DELETE',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name }),
    });
    if (!res.ok) throw displayError(message("ui:m_390fccbc4f95cb0465c9"));
    return res.json();
  },

  async uploadHarvesterPreset(file: File, name?: string): Promise<{success: boolean; message: string; name: string}> {
    const formData = new FormData();
    formData.append('file', file);
    if (name) {
      formData.append('name', name);
    }

    const res = await fetch(`${apiBase}/harvesters/presets/upload`, {
      method: 'POST',
      body: formData,
    });
    if (!res.ok) throw displayError(message("ui:m_8408d8c818528e270e0c"));
    return res.json();
  },

  async downloadHarvesterPreset(name: string): Promise<Blob> {
    const res = await fetch(`${apiBase}/harvesters/presets/download?name=${encodeURIComponent(name)}`);
    if (!res.ok) throw displayError(message("ui:m_f70ea0e62f746529fdcd"));
    return res.blob();
  },

  async getFingerprints(params?: {
    limit?: number;
    offset?: number;
    type?: string;
    search?: string;
    communityIds?: string[];
    sortField?: 'fingerprint' | 'type' | 'count' | 'hosts';
    sortOrder?: 'asc' | 'desc';
  }): Promise<FingerprintsResponse> {
    const queryParams = new URLSearchParams();
    if (params?.limit !== undefined) queryParams.set('limit', params.limit.toString());
    if (params?.offset !== undefined) queryParams.set('offset', params.offset.toString());
    if (params?.type) queryParams.set('type', params.type);
    if (params?.search) queryParams.set('search', params.search);
    if (params?.sortField) queryParams.set('sortField', params.sortField);
    if (params?.sortOrder) queryParams.set('sortOrder', params.sortOrder);
    if (params?.communityIds) {
      for (const cid of params.communityIds) {
        if (cid) queryParams.append('communityId', cid);
      }
    }

    const qs = queryParams.toString();
    const url = qs ? `${apiBase}/fingerprints?${qs}` : `${apiBase}/fingerprints`;
    const res = await fetch(url);
    if (!res.ok) throw displayError(message("ui:m_d28e5aa192b3d7bccca2"));
    return res.json();
  },

  async getServiceSignatures(): Promise<ServiceSignaturesResponse> {
    const res = await fetch(`${apiBase}/service-signatures`);
    if (!res.ok) throw displayError(message("removed:m_2afaa350596ee4f67b65"));
    return res.json();
  },

  async getServiceSignatureStatus(selection = ''): Promise<ServiceSignatureInventory> {
    const res = await fetch(`${apiBase}/service-signatures/status${selection}`);
    if (!res.ok) throw displayError(message("removed:m_a93de149ab4a85490b22", { arg0: await res.text() }));
    return res.json();
  },

  async getDecoderConfig(): Promise<DecoderConfig> {
    const res = await fetch(`${apiBase}/decoders/config`);
    if (!res.ok) throw displayError(message("ui:m_e981cbd75cde52ec62b0"));
    return res.json();
  },

  async saveDecoderConfig(config: DecoderConfig): Promise<{success: boolean; message: string}> {
    const res = await fetch(`${apiBase}/decoders/config`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(config),
    });
    if (!res.ok) throw displayError(message("ui:m_ef4bbf8256294152bb4b"));
    return res.json();
  },

  async listDecoderConfigs(): Promise<DecoderConfigFile[]> {
    const res = await fetch(`${apiBase}/decoders/config/list`);
    if (!res.ok) throw displayError(message("ui:m_8003049f673edc84f8da"));
    return res.json();
  },

  async loadDecoderConfig(name: string): Promise<{success: boolean; message: string; config: DecoderConfig; warning?: string}> {
    const res = await fetch(`${apiBase}/decoders/config/load`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name }),
    });
    if (!res.ok) throw displayError(message("ui:m_680b86f4c7f7f1e283a5"));
    return res.json();
  },

  async uploadDecoderConfig(file: File, name?: string, apply?: boolean): Promise<{success: boolean; message: string; name: string; applied: boolean}> {
    const formData = new FormData();
    formData.append('file', file);
    if (name) formData.append('name', name);
    if (apply) formData.append('apply', 'true');

    const res = await fetch(`${apiBase}/decoders/config/upload`, {
      method: 'POST',
      body: formData,
    });

    if (!res.ok) {
      const error = await res.json();
      throw displayError(error.error || error.message || message("ui:m_f8e877c74c2b6062c4cd"));
    }

    return res.json();
  },

  async deleteDecoderConfig(name: string): Promise<{success: boolean; message: string}> {
    const res = await fetch(`${apiBase}/decoders/config/delete`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name }),
    });
    if (!res.ok) throw displayError(message("ui:m_92e2be095339bb0a0219"));
    return res.json();
  },

  async saveDecoderConfigAs(name: string, config: DecoderConfig): Promise<{success: boolean; message: string; name: string}> {
    const res = await fetch(`${apiBase}/decoders/config/save-as`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, config }),
    });
    if (!res.ok) throw displayError(message("ui:m_67beed4c7bbe87c2a06a"));
    return res.json();
  },

  async getDecoderFields(decoderName: string): Promise<DecoderFieldsResponse> {
    const res = await fetch(`${apiBase}/decoders/${encodeURIComponent(decoderName)}/fields`);
    if (!res.ok) throw displayError(message("ui:m_c47f74bcd0257a51f890"));
    return res.json();
  },

  async getAllDecoderFields(): Promise<AllDecoderFieldsResponse> {
    const res = await fetch(`${apiBase}/decoders/fields`);
    if (!res.ok) throw displayError(message("ui:m_01ce52513239518145bc"));
    return res.json();
  },

  async getSystemInfo(): Promise<SystemInfo> {
    const res = await fetch(`${apiBase}/system-info`);
    if (!res.ok) throw displayError(message("ui:m_4f10c0343acc5848ee8f"));
    return res.json();
  },

  async getBPFInfo(): Promise<BPFInfoResponse> {
    const res = await fetch(`${apiBase}/config/bpf`);
    if (!res.ok) throw displayError(message("ui:m_62d44f43292654ac92b9"));
    return res.json();
  },

  async saveBPFConfig(config: BPFConfig): Promise<{success: boolean; message: string}> {
    const res = await fetch(`${apiBase}/config/bpf`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(config),
    });
    if (!res.ok) throw displayError(message("ui:m_f99718907d0e296256a2"));
    return res.json();
  },

  // Create SSE connection for streaming audit records
  streamAuditRecords(
    type: string,
    offset: number,
    limit: number,
    onRecord: (record: Record<string, unknown>) => void,
    onProgress?: (count: number, scanned?: number) => void,
    onComplete?: (total: number, scanned?: number, executionTimeMs?: number) => void,
    onError?: (error: string, presentation?: MessageText) => void,
    filter?: string,
    communityIds?: readonly string[],
    evidenceSource?: import('./analyst').AnalystSource
  ): EventSource {
    let url = `${apiBase}/audit/${type}/stream?offset=${offset}&limit=${limit}`;
    if (evidenceSource) {
      const params = new URLSearchParams({ evidence: '1', runId: evidenceSource.binding.runId, sourceSHA256: evidenceSource.binding.sourceSHA256, manifestSHA256: evidenceSource.binding.manifestSHA256 });
      if (evidenceSource.sessionId) params.set('sessionId', evidenceSource.sessionId);
      if (evidenceSource.inputFile) params.set('inputFile', evidenceSource.inputFile);
      url += `&${params}`;
    }
    if (filter) {
      url += `&filter=${encodeURIComponent(filter)}`;
    }
    communityIds?.forEach(id => {
      url += `&communityId=${encodeURIComponent(id)}`;
    });
    
    console.log('[API] Creating EventSource for:', url);
    const eventSource = new EventSource(localeURL(url));
    
    let hasReceivedData = false;
    let timeoutId: ReturnType<typeof setTimeout> | null = null;
    
    // Set a timeout to detect stalled connections (30 seconds)
    const resetTimeout = () => {
      if (timeoutId) clearTimeout(timeoutId);
      timeoutId = setTimeout(() => {
        console.error('[API] Stream timeout - no data received for 30 seconds');
        if (!hasReceivedData && onError) {
          onError(messageSource(streamMessage("ui:m_c99b25bf258b87808ab4")), streamMessage("ui:m_c99b25bf258b87808ab4"));
        }
        eventSource.close();
      }, 30000);
    };
    
    resetTimeout();

    eventSource.addEventListener('open', () => {
      console.log('[API] EventSource connection opened');
      hasReceivedData = true; // Consider connection open as "data received" to prevent premature timeout
      resetTimeout();
    });

    eventSource.addEventListener('record', (e) => {
      hasReceivedData = true;
      resetTimeout();
      try {
        const record = JSON.parse(e.data);
        onRecord(record);
      } catch (err) {
        console.error('Failed to parse record:', err);
      }
    });

    if (onProgress) {
      eventSource.addEventListener('progress', (e) => {
        hasReceivedData = true;
        resetTimeout();
        try {
          const data = JSON.parse(e.data);
          onProgress(data.count, data.scanned);
        } catch (err) {
          console.error('Failed to parse progress:', err);
        }
      });
    }

    if (onComplete) {
      eventSource.addEventListener('complete', (e) => {
        hasReceivedData = true;
        if (timeoutId) clearTimeout(timeoutId);
        try {
          const data = JSON.parse(e.data);
          onComplete(data.total, data.scanned, data.executionTimeMs);
          eventSource.close();
        } catch (err) {
          console.error('Failed to parse complete:', err);
        }
      });
    }

    // Handle custom error events sent from server (with data)
    eventSource.addEventListener('error', (e: Event) => {
      const messageEvent = e as MessageEvent;
      
      // Only handle if this is a custom error event with data from the server
      if (messageEvent.data) {
        if (timeoutId) clearTimeout(timeoutId);
        try {
          const error = JSON.parse(messageEvent.data);
          console.error('[API] Custom error from server:', error);
          if (onError) onError(error.error, presentationValue(error, 'message'));
          eventSource.close();
        } catch (err) {
          console.error('[API] Failed to parse error data:', err);
          if (onError) onError(messageSource(streamMessage("ui:m_4fd8ae2d335528630f5b")), streamMessage("ui:m_4fd8ae2d335528630f5b"));
          eventSource.close();
        }
      }
    });
    
    // Handle standard EventSource connection errors (built-in onerror)
    eventSource.onerror = (e) => {
      if (timeoutId) clearTimeout(timeoutId);
      console.error('[API] EventSource onerror fired, readyState:', eventSource.readyState);
      
      // Only report error if we haven't received any data yet or if truly closed
      if (!hasReceivedData) {
        if (onError) {
          onError(messageSource(streamMessage("ui:m_549b25bc014efc371346")), streamMessage("ui:m_549b25bc014efc371346"));
        }
        eventSource.close();
      } else if (eventSource.readyState === EventSource.CLOSED) {
        console.log('[API] EventSource closed after receiving data (this is normal on completion)');
        // Don't report error if we successfully received data and then closed
      }
    };

    return eventSource;
  },

  async getNetworkInterfaces(): Promise<NetworkInterfaceInfo[]> {
    const res = await fetch(`${apiBase}/network-interfaces`);
    if (!res.ok) throw displayError(message("ui:m_431e3b8398731b8a5303"));
    return res.json();
  },

  async stopCapture(): Promise<{success: boolean; message: string}> {
    const res = await fetch(`${apiBase}/stop-capture`, {
      method: 'POST',
    });
    if (!res.ok) throw displayError(message("ui:m_fcfb361562d5e7558310"));
    return res.json();
  },

  /** Owned live captures; hosted service mode answers 403 and lists none. */
  async getLiveCaptures(): Promise<LiveCaptureListing> {
    const res = await fetch(`${apiBase}/live-capture`);
    if (res.status === 403 || res.status === 404) return { captures: [], sessions: [] };
    if (!res.ok) throw displayError(await describeFailure(res, message("ui:m_fcfb361562d5e7558310")));
    return res.json();
  },

  /** Stops a live capture: a continuous session by its id, or a bounded capture by its session id. */
  async stopLiveCapture(sessionId: string): Promise<void> {
    const res = await fetch(`${apiBase}/stop-capture?sessionId=${encodeURIComponent(sessionId)}`, { method: 'POST' });
    if (!res.ok) throw displayError(await describeFailure(res, message("ui:m_fcfb361562d5e7558310")));
  },

  /** Follows committed records of the selected live capture (events: record, heartbeat, gap, complete, error). */
  followAuditRecords(type: string, options: AuditFollowOptions = {}): EventSource {
    const params = new URLSearchParams();
    if (options.cursor) params.set('cursor', options.cursor);
    else params.set('from', 'now');
    if (options.filter) params.set('filter', options.filter);
    options.communityIds?.forEach(id => params.append('communityId', id));
    return new EventSource(localeURL(`${apiBase}/audit/${encodeURIComponent(type)}/follow?${params}`));
  },

  async getChartData(type: string, field: string, interval: string): Promise<ChartDataResponse> {
    const res = await fetch(`${apiBase}/chart/data?format=json&type=${encodeURIComponent(type)}&field=${encodeURIComponent(field)}&interval=${encodeURIComponent(interval)}`);
    if (!res.ok) throw displayError(message("ui:m_030e4fb02a8e0318de27"));
    return res.json();
  },

  async getChartFields(type: string, scope?: string): Promise<ChartFieldsResponse> {
    const params = new URLSearchParams({ type });
    if (scope) params.set('scope', scope);
    const res = await fetch(`${apiBase}/chart/fields?${params.toString()}`);
    if (!res.ok) {
      if (res.status === 404) {
        throw displayError(message("ui:m_35176bcbf8b5f7d52670"));
      }
      if (res.status === 503) {
        throw displayError(message("ui:m_f0aaa0259343f13f2341"));
      }
      const text = await res.text();
      throw displayError(text || message("ui:m_294ee886b2a4a96ff1f1"));
    }
    return res.json();
  },

  async listDashboards(): Promise<Dashboard[]> {
    const res = await fetch(`${apiBase}/dashboards`);
    if (!res.ok) throw await dashboardError(res, translate("ui:m_825f6120220786cad43b"));
    return res.json();
  },

  async getDashboard(id: string): Promise<Dashboard> {
    const res = await fetch(`${apiBase}/dashboards/${encodeURIComponent(id)}`);
    if (!res.ok) throw await dashboardError(res, translate("ui:m_652020877c91a282a3d6"));
    return res.json();
  },

  async createDashboard(input: DashboardCreateInput): Promise<Dashboard> {
    const res = await fetch(`${apiBase}/dashboards`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(input),
    });
    if (!res.ok) throw await dashboardError(res, translate("ui:m_f2a56215a76c72ce7f68"));
    return res.json();
  },

  async updateDashboard(id: string, dashboard: Dashboard): Promise<Dashboard> {
    const res = await fetch(`${apiBase}/dashboards/${encodeURIComponent(id)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(dashboard),
    });
    if (!res.ok) throw await dashboardError(res, translate("ui:m_719440362554d401351d"));
    return res.json();
  },

  async deleteDashboard(id: string): Promise<void> {
    const res = await fetch(`${apiBase}/dashboards/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
    if (!res.ok && res.status !== 204) {
      throw await dashboardError(res, translate("ui:m_e421db2cfe18cc19eea0"));
    }
  },

  async getProtocolHierarchy(): Promise<ProtocolHierarchyResponse> {
    const res = await fetch(`${apiBase}/visualize/protocol-hierarchy`);
    if (!res.ok) {
      if (res.status === 503) {
        throw displayError(message("ui:m_f0aaa0259343f13f2341"));
      }
      const text = await res.text();
      throw displayError(text || message("ui:m_be5cf7d586cf98c11f56"));
    }
    return res.json();
  },

  async reportIssue(sessionId: string, description: string): Promise<ReportIssueResponse> {
    const res = await fetch(`${apiBase}/report-issue`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ sessionId, description }),
    });

    if (!res.ok) {
      const error = await res.json();
      throw displayError(error.error || error.message || message("ui:m_06549e3a423361c92df9"));
    }

    return res.json();
  },

  // Rules API
  async getOfflinePacks(): Promise<{ format: string; packs: { name: string; yaml: string }[]; upload: boolean; limits: Record<string, number> }> {
    return offlineResponse(await fetch(`${apiBase}/rules/offline/packs`));
  },
  async getArtifactAnalysis(selection: OfflineSelection): Promise<ArtifactAnalysisReport> {
    const query = new URLSearchParams();
    if (selection.inputFile) query.set('inputFile', selection.inputFile);
    if (selection.sessionId) query.set('sessionId', selection.sessionId);
    return offlineResponse(await fetch(`${apiBase}/artifact-analysis?${query}`));
  },
  async validateOfflinePack(yaml: string): Promise<OfflineValidation> {
    const res = await fetch(`${apiBase}/rules/offline/validate`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ yaml }),
    });
    if (res.status === 400) return res.json();
    return offlineResponse(res);
  },
  async executeOfflinePack(yaml: string, selection: OfflineSelection, signal?: AbortSignal): Promise<OfflineExecution> {
    const res = await fetch(`${apiBase}/rules/offline/execute`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ yaml, ...selection }), signal,
    });
    if (res.status === 422) return res.json();
    return offlineResponse(res);
  },
  async getOfflineEvaluations(selection: OfflineSelection): Promise<{ evaluations: OfflineReport[] }> {
    const query = new URLSearchParams();
    if (selection.inputFile) query.set('inputFile', selection.inputFile);
    if (selection.sessionId) query.set('sessionId', selection.sessionId);
    return offlineResponse(await fetch(`${apiBase}/rules/offline/evaluations?${query}`));
  },
  async getRules(): Promise<RulesResponse> {
    const res = await fetch(`${apiBase}/rules`);
    if (!res.ok) throw displayError(message("ui:m_7a24a433c57085cd9675"));
    return res.json();
  },

  async getRule(id: string): Promise<Rule> {
    const res = await fetch(`${apiBase}/rules/${encodeURIComponent(id)}`);
    if (!res.ok) throw displayError(message("ui:m_847431da6558b0aa39b6"));
    return res.json();
  },

  async createRule(rule: CreateRuleRequest): Promise<{success: boolean; message: string; rule: Rule}> {
    const res = await fetch(`${apiBase}/rules`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(rule),
    });
    if (!res.ok) {
      const error = await res.json();
      throw displayError(error.error || message("ui:m_0329ab203cc914aa6305"));
    }
    return res.json();
  },

  async updateRule(id: string, rule: UpdateRuleRequest): Promise<{success: boolean; message: string}> {
    const res = await fetch(`${apiBase}/rules/${encodeURIComponent(id)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(rule),
    });
    if (!res.ok) {
      const error = await res.json();
      throw displayError(error.error || message("ui:m_22c14445e6a364088568"));
    }
    return res.json();
  },

  async deleteRule(id: string): Promise<{success: boolean; message: string}> {
    const res = await fetch(`${apiBase}/rules/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
    if (!res.ok) {
      const error = await res.json();
      throw displayError(error.error || message("ui:m_f5401b1701c733b124c4"));
    }
    return res.json();
  },

  async executeRule(ruleId: string): Promise<{success: boolean; message: string; alertsCount: number; recordsRead: number; executionTimeMs: number; captures?: CaptureRef[]; captureResults?: RuleCaptureResult[]}> {
    const res = await fetch(`${apiBase}/rules/execute`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ruleId }),
    });
    if (!res.ok) {
      const error = await res.json();
      throw displayError(error.error || message("ui:m_7b41bfb23e0b222578aa"));
    }
    return res.json();
  },

  async executeAllRules(): Promise<{
    success: boolean; 
    message: string; 
    totalAlerts: number; 
    totalRecords: number; 
    executionTimeMs: number;
    ruleResults: Array<{
      ruleName: string;
      alertsCount: number;
      recordsRead: number;
      success: boolean;
      error?: string;
      executionTimeMs: number;
    }>;
    captures?: CaptureRef[];
    captureResults?: RuleCaptureResult[];
  }> {
    const res = await fetch(`${apiBase}/rules/execute-all`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
    });
    if (!res.ok) {
      const error = await res.json();
      throw displayError(error.error || message("ui:m_f5671b434db8d6900157"));
    }
    return res.json();
  },

  // Rule Sets API
  async getRuleSets(): Promise<RuleSetsResponse> {
    const res = await fetch(`${apiBase}/rule-sets`);
    if (!res.ok) throw displayError(message("ui:m_4eabace7030202f668cc"));
    return res.json();
  },

  async updateRuleSet(name: string, request: UpdateRuleSetRequest): Promise<{success: boolean; message: string; rulesAffected: number}> {
    const res = await fetch(`${apiBase}/rule-sets/${encodeURIComponent(name)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(request),
    });
    if (!res.ok) {
      const error = await res.json();
      throw displayError(error.error || message("ui:m_6dce3a0e087b070a80f0"));
    }
    return res.json();
  },

  // Injection Rules API
  async getInjectionRules(): Promise<InjectionRulesResponse> {
    const res = await fetch(`${apiBase}/injection-rules`);
    if (!res.ok) throw displayError(message("removed:m_d477a2c503c5a2d8a564"));
    return res.json();
  },

  async getInjectionRule(id: string): Promise<InjectionRule> {
    const res = await fetch(`${apiBase}/injection-rules/${encodeURIComponent(id)}`);
    if (!res.ok) throw displayError(message("removed:m_23b7fd95c33fb0439b53"));
    return res.json();
  },

  async createInjectionRule(rule: CreateInjectionRuleRequest): Promise<{success: boolean; message: string; rule: InjectionRule}> {
    const res = await fetch(`${apiBase}/injection-rules`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(rule),
    });
    if (!res.ok) {
      const error = await res.json();
      throw displayError(error.error || message("removed:m_03e02d2b588fddde91d7"));
    }
    return res.json();
  },

  async updateInjectionRule(id: string, rule: UpdateInjectionRuleRequest): Promise<{success: boolean; message: string}> {
    const res = await fetch(`${apiBase}/injection-rules/${encodeURIComponent(id)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(rule),
    });
    if (!res.ok) {
      const error = await res.json();
      throw displayError(error.error || message("removed:m_773388bb9d5800200cb7"));
    }
    return res.json();
  },

  async toggleInjectionRule(id: string, enabled: boolean): Promise<{success: boolean; message: string; enabled: boolean}> {
    const res = await fetch(`${apiBase}/injection-rules/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled }),
    });
    if (!res.ok) {
      const error = await res.json();
      throw displayError(error.error || message("removed:m_18d0f0dbf7ca925fe9fc"));
    }
    return res.json();
  },

  async deleteInjectionRule(id: string): Promise<{success: boolean; message: string}> {
    const res = await fetch(`${apiBase}/injection-rules/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
    if (!res.ok) {
      const error = await res.json();
      throw displayError(error.error || message("removed:m_4d7dd5623ec0c208812f"));
    }
    return res.json();
  },

  async getInjectionEvents(filters?: { rule?: string; result?: string; action?: string }): Promise<InjectionEventsResponse> {
    const params = new URLSearchParams();
    if (filters?.rule) params.set('rule', filters.rule);
    if (filters?.result) params.set('result', filters.result);
    if (filters?.action) params.set('action', filters.action);
    const queryString = params.toString();
    const res = await fetch(`${apiBase}/injection-events${queryString ? `?${queryString}` : ''}`);
    if (!res.ok) throw displayError(message("removed:m_719098238025e686e9bb"));
    return res.json();
  },

  async clearInjectionEvents(): Promise<{success: boolean; message: string}> {
    const res = await fetch(`${apiBase}/injection-events/clear`, {
      method: 'DELETE',
    });
    if (!res.ok) throw displayError(message("removed:m_87d4c0a44050d58a0a27"));
    return res.json();
  },

  async getInjectionStats(): Promise<InjectionStatsResponse> {
    const res = await fetch(`${apiBase}/injection-stats`);
    if (!res.ok) throw displayError(message("removed:m_89062d7519a0280094fb"));
    return res.json();
  },

  async getInjectionActions(): Promise<{actions: InjectionAction[]}> {
    const res = await fetch(`${apiBase}/injection-actions`);
    if (!res.ok) throw displayError(message("removed:m_edc5654a779070d1999a"));
    return res.json();
  },

  // Alerts API
  async getFeatures(): Promise<FeaturesResponse> {
    const res = await fetch(`${apiBase}/features`, { cache: 'no-store' });
    if (res.status === 404) return { features: [] };
    if (!res.ok) throw displayError(message("ui:m_f653fd5a5652e1b175f8"));
    return res.json();
  },
  async setFeature(name: string, enabled: boolean): Promise<FeaturesResponse> {
    const res = await fetch(`${apiBase}/features`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name, enabled }) });
    if (!res.ok) throw displayError((await res.json().catch(() => ({}))).error || message("ui:m_c8fd5691afc2d5e00f52"));
    return res.json();
  },
  async getRelatedEvidence(selector: EvidenceSelector, inputFile?: string): Promise<RelatedEvidenceResponse> {
    const params = new URLSearchParams(Object.entries(selector).filter(([, v]) => v !== undefined && v !== '').map(([k, v]) => [k, String(v)]));
    if (inputFile) params.set('inputFile', inputFile);
    const res = await fetch(`${apiBase}/evidence/related?${params}`, { cache: 'no-store' });
    const body = await res.json().catch(() => ({}));
    if (res.status === 409) return { status: 'disabled', error: body.error || translate("ui:m_21240daff241942088c4") };
    if (res.status === 404) return { status: 'not-found', error: body.error || translate("ui:m_813d32d9faf0cb43391a") };
    if (!res.ok) return { status: 'unavailable', error: body.error || `HTTP ${res.status}` };
    const result = parseRelatedEvidence(body);
    return result ? { status: 'ok', result } : { status: 'unavailable', error: translate("ui:m_8f05e38771f0cca87023") };
  },
  async getNetworkDetectionStats(inputFile?: string): Promise<NetworkDetectionStats | null> {
    const query = inputFile ? `?inputFile=${encodeURIComponent(inputFile)}` : '';
    const res = await fetch(`${apiBase}/network-detection${query}`);
    if (res.status === 404) return null;
    if (!res.ok) throw displayError(message("ui:m_785e45407cc8184d13c6"));
    return res.json();
  },
  async getAlerts(params?: {
    limit?: number;
    offset?: number;
    severity?: string;
    ruleName?: string;
    groupId?: string;
    sort?: 'asc' | 'desc';
    kind?: 'finding' | 'inventory' | 'all';
  }): Promise<AlertsResponse> {
    const queryParams = new URLSearchParams();
    if (params?.kind) queryParams.set('kind', params.kind);
    if (params?.groupId) queryParams.set('groupId', params.groupId);
    if (params?.limit) queryParams.set('limit', params.limit.toString());
    if (params?.offset) queryParams.set('offset', params.offset.toString());
    if (params?.severity) queryParams.set('severity', params.severity);
    if (params?.ruleName) queryParams.set('ruleName', params.ruleName);
    if (params?.sort) queryParams.set('sort', params.sort);

    const res = await fetch(`${apiBase}/alerts?${queryParams}`);
    if (!res.ok) throw displayError(message("ui:m_05bf5540ee83ba46c33c"));
    return res.json();
  },

  async getGroupedAlerts(params?: {
	classification?: string;
    limit?: number;
    offset?: number;
    severity?: string;
    ruleName?: string;
    sort?: 'asc' | 'desc';
    sortBy?: 'count' | 'lastSeen' | 'firstSeen' | 'severity';
    hideResolved?: boolean;
    kind?: 'finding' | 'inventory' | 'all';
  }): Promise<GroupedAlertsResponse> {
    const queryParams = new URLSearchParams();
    if (params?.kind) queryParams.set('kind', params.kind);
    if (params?.hideResolved) queryParams.set('hideResolved', 'true');
    if (params?.limit) queryParams.set('limit', params.limit.toString());
    if (params?.offset) queryParams.set('offset', params.offset.toString());
    if (params?.severity) queryParams.set('severity', params.severity);
    if (params?.ruleName) queryParams.set('ruleName', params.ruleName);
    if (params?.sort) queryParams.set('sort', params.sort);
    if (params?.sortBy) queryParams.set('sortBy', params.sortBy);
    if (params?.classification) queryParams.set('classification', params.classification);

    const res = await fetch(`${apiBase}/alerts/grouped?${queryParams}`);
    if (!res.ok) throw displayError(message("ui:m_9cc39bcf55e7ebb45802"));
    return res.json();
  },

  async getAlertStats(kind?: 'finding' | 'inventory' | 'all'): Promise<AlertStatsResponse> {
    const res = await fetch(`${apiBase}/alerts/stats${kind ? `?kind=${kind}` : ''}`);
    if (!res.ok) throw displayError(message("ui:m_5f87753fdf991c057a54"));
    return res.json();
  },

  async clearAlerts(): Promise<{success: boolean; message: string}> {
    const res = await fetch(`${apiBase}/alerts/clear`, {
      method: 'POST',
    });
    if (!res.ok) throw displayError(message("ui:m_83302aaa9554beb6daa9"));
    return res.json();
  },

  async resolveAlert(alertId?: string, groupId?: string): Promise<{success: boolean; message: string; resolvedAt: number; resolvedIds?: string[]}> {
    const res = await fetch(`${apiBase}/alerts/resolve`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ alertId, groupId }),
    });
    if (!res.ok) throw displayError(message("ui:m_167b8f7948d9aaeae1d6"));
    return res.json();
  },

  async unresolveAlert(alertId?: string, groupId?: string): Promise<{success: boolean; message: string; unresolvedIds?: string[]}> {
    const res = await fetch(`${apiBase}/alerts/unresolve`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ alertId, groupId }),
    });
    if (!res.ok) throw displayError(message("ui:m_b7225331f84d37b3fb97"));
    return res.json();
  },

  // Files API
  async getExtractedFiles(): Promise<ExtractedFilesResponse> {
    const res = await fetch(`${apiBase}/extracted-files`);
    if (!res.ok) throw displayError(message("ui:m_5e3a99b418e3682fb1c4"));
    return res.json();
  },

  downloadExtractedFile(relativePath: string): string {
    // Return the download URL for the file
    return scopeCaptureURL(`${apiBase}/extracted-files/download/${encodeURIComponent(relativePath)}`, captureId);
  },

  downloadAllExtractedFiles(): string {
    // Return the download URL for all extracted files as a zip
    return scopeCaptureURL(`${apiBase}/extracted-files/download-all`, captureId);
  },

  async getExtractedFileContent(relativePath: string, offset: number = 0, limit: number = 16384): Promise<ExtractedFileContentResponse> {
    const res = await fetch(`${apiBase}/extracted-files/content/${encodeURIComponent(relativePath)}?offset=${offset}&limit=${limit}`);
    if (!res.ok) throw displayError(message("ui:m_41f2c1cdb5f645f47637"));
    return res.json();
  },

  downloadInputFile(identifier: string): string {
    // Return the download URL for the input PCAP file
    // identifier is sessionId in service mode or file path in local mode
    return `${apiBase}/files/input/download/${encodeURIComponent(identifier)}`;
  },

  // Get field information for autocomplete
  async getAuditRecordFields(type: string): Promise<FieldsResponse> {
    const res = await fetch(`${apiBase}/audit/${encodeURIComponent(type)}/fields`);
    if (!res.ok) throw displayError(message("ui:m_bc3986afb9c063056e19"));
    return res.json();
  },

  // Get sample field values for autocomplete
  async getAuditRecordFieldValues(type: string): Promise<FieldValuesResponse> {
    const res = await fetch(`${apiBase}/audit/${encodeURIComponent(type)}/values`);
    if (!res.ok) throw displayError(message("ui:m_40a9554e309a9bbd3be1"));
    return res.json();
  },

  // Error Logs API
  async getErrorLogs(): Promise<ErrorLogInfo[]> {
    const res = await fetch(`${apiBase}/error-logs`);
    if (!res.ok) throw displayError(message("ui:m_7690fd3afe4a4f3ce4b1"));
    return res.json();
  },

  async getAggregatedErrors(): Promise<AggregatedError[]> {
    const res = await fetch(`${apiBase}/error-logs/aggregated`);
    if (!res.ok) throw displayError(message("ui:m_e8794a9d80507f3e349f"));
    return res.json();
  },

  // Conversation Data API
  async getConnectionConversation(
    srcIP: string,
    srcPort: string,
    dstIP: string,
    dstPort: string,
    protocol: string,
    offset?: number,
    limit?: number
  ): Promise<ConversationData> {
    const params = new URLSearchParams({
      srcIP,
      srcPort,
      dstIP,
      dstPort,
      protocol,
    });
    if (offset !== undefined) {
      params.set('offset', offset.toString());
    }
    if (limit !== undefined) {
      params.set('limit', limit.toString());
    }
    const res = await fetch(`${apiBase}/connections/conversation?${params}`);
    if (!res.ok) throw displayError(message("ui:m_157ee915d908d143ebdf"));
    return res.json();
  },

  // Network-layer Conversation Data API (for ICMP, IGMP, GRE, etc.)
  async getNetworkConversation(
    srcIP: string,
    dstIP: string,
    protocol: string,
    offset?: number,
    limit?: number
  ): Promise<ConversationData> {
    const params = new URLSearchParams({
      srcIP,
      dstIP,
      protocol,
    });
    if (offset !== undefined) {
      params.set('offset', offset.toString());
    }
    if (limit !== undefined) {
      params.set('limit', limit.toString());
    }
    const res = await fetch(`${apiBase}/connections/network-conversation?${params}`);
    if (!res.ok) throw displayError(message("ui:m_cc860b52cbdda0dffc49"));
    return res.json();
  },

  // Count APIs for menu badges
  async getHostsCount(): Promise<number> {
    const res = await fetch(`${apiBase}/hosts`);
    if (!res.ok) return 0;
    const data = await res.json();
    return data.totalCount || 0;
  },

  async getDevicesCount(): Promise<number> {
    const res = await fetch(`${apiBase}/devices`);
    if (!res.ok) return 0;
    const data = await res.json();
    return data.totalCount || 0;
  },

  async getConnectionsCount(): Promise<number> {
    const res = await fetch(`${apiBase}/connections`);
    if (!res.ok) return 0;
    const data = await res.json();
    return data.totalCount || 0;
  },

  async getCertificatesCount(): Promise<number> {
    const res = await fetch(`${apiBase}/certificates`);
    if (!res.ok) return 0;
    const data = await res.json();
    return data.totalCount || 0;
  },

  async getHTTPCount(): Promise<number> {
    const res = await fetch(`${apiBase}/http`);
    if (!res.ok) return 0;
    const data = await res.json();
    return data.totalCount || 0;
  },

  async getSecretCount(): Promise<number> {
    const res = await fetch(`${apiBase}/secrets`);
    if (!res.ok) return 0;
    const data = await res.json();
    return data.totalCount || 0;
  },

  async getDomainsCount(): Promise<number> {
    const res = await fetch(`${apiBase}/domains`);
    if (!res.ok) return 0;
    const data = await res.json();
    return data.totalCount || 0;
  },

  async getFingerprintsCount(): Promise<number> {
    const res = await fetch(`${apiBase}/fingerprints`);
    if (!res.ok) return 0;
    const data = await res.json();
    return data.totalCount || 0;
  },

  async getSoftwareCount(): Promise<number> {
    const res = await fetch(`${apiBase}/software`);
    if (!res.ok) return 0;
    const data = await res.json();
    return data.totalCount || 0;
  },

  async getVulnerabilitiesCount(): Promise<number> {
    const res = await fetch(`${apiBase}/vulnerabilities`);
    if (!res.ok) return 0;
    const data = await res.json();
    return data.totalVulns || 0;
  },

  async getAuditRecordsCount(): Promise<number> {
    const res = await fetch(`${apiBase}/files/audit`);
    if (!res.ok) return 0;
    const data = await res.json();
    return data.length || 0;
  },

  async getServicesCount(): Promise<number> {
    const res = await fetch(`${apiBase}/services`);
    if (!res.ok) return 0;
    const data = await res.json();
    return data.totalCount || 0;
  },

  async getLogsCount(): Promise<number> {
    const res = await fetch(`${apiBase}/files/logs`);
    if (!res.ok) return 0;
    const data = await res.json();
    return data.length || 0;
  },

  // Get all menu counts efficiently in a single request
  // Supports community ID filtering via optional communityIds parameter
  async getMenuCounts(communityIds?: string[]): Promise<MenuCountsResponse> {
    let url = `${apiBase}/menu-counts`;
    if (communityIds && communityIds.length > 0) {
      url += `?communityIds=${encodeURIComponent(communityIds.join(','))}`;
    }
    const res = await fetch(url);
    if (!res.ok) {
      return {
        hostsCount: 0,
        devicesCount: 0,
        connectionsCount: 0,
        httpCount: 0,
        certificatesCount: 0,
        secretCount: 0,
        domainsCount: 0,
        fingerprintsCount: 0,
        softwareCount: 0,
        vulnerabilitiesCount: 0,
        auditRecordsCount: 0,
        servicesCount: 0,
        logsCount: 0,
        alertsGroupCount: 0,
        extractedFilesCount: 0,
      };
    }
    return res.json();
  },

  async reanalyzeFile(inputFile: string, sessionId?: string, options?: ChildAnalysisOptions): Promise<{success: boolean; message: string; filename?: string; path?: string; sessionId?: string}> {
    const res = await fetch(`${apiBase}/reanalyze`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ inputFile, sessionId, ...options }),
    });
    if (!res.ok) {
      const errorText = await res.text();
      throw displayError(errorText || message("ui:m_6a752cf03eb74e2f4fa0"));
    }
    return res.json();
  },

  // YARA Rules API
  async getYaraStatus(): Promise<YaraStatusResponse> {
    const res = await fetch(`${apiBase}/yara/status`);
    if (!res.ok) throw displayError(message("removed:m_eb02a71aad916d7b78d7"));
    return res.json();
  },

  async getYaraRules(): Promise<{ rules: YaraRuleInfo[] }> {
    const res = await fetch(`${apiBase}/yara/rules`);
    if (!res.ok) throw displayError(message("removed:m_18918565b7bf9cb4866a"));
    return res.json();
  },

  async uploadYaraRule(file: File): Promise<{ message: string; filename: string; ruleCount: number }> {
    const formData = new FormData();
    formData.append('file', file);
    const res = await fetch(`${apiBase}/yara/rules/upload`, {
      method: 'POST',
      body: formData,
    });
    if (!res.ok) {
      const err = await res.json();
      throw displayError(err.details || err.error || message("removed:m_1740685ccc632dabe02e"));
    }
    return res.json();
  },

  async getYaraRuleContent(name: string): Promise<{ name: string; filename: string; content: string }> {
    const res = await fetch(`${apiBase}/yara/rules/${encodeURIComponent(name)}`);
    if (!res.ok) throw displayError(message("removed:m_0db3fcc67faabda8ae9a"));
    return res.json();
  },

  async updateYaraRule(name: string, update: { content?: string; enabled?: boolean }): Promise<{ message: string }> {
    const res = await fetch(`${apiBase}/yara/rules/${encodeURIComponent(name)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(update),
    });
    if (!res.ok) {
      const err = await res.json();
      throw displayError(err.details || err.error || message("removed:m_7ab4a9e7082cbf9e34a1"));
    }
    return res.json();
  },

  async deleteYaraRule(name: string): Promise<{ message: string }> {
    const res = await fetch(`${apiBase}/yara/rules/${encodeURIComponent(name)}`, {
      method: 'DELETE',
    });
    if (!res.ok) throw displayError(message("removed:m_128aa8de64cca3aa96da"));
    return res.json();
  },

  async scanWithYara(): Promise<YaraScanResponse> {
    const res = await fetch(`${apiBase}/yara/scan`, { method: 'POST' });
    if (!res.ok) {
      const err = await res.json();
      throw displayError(err.error || message("removed:m_c43297d2e74c9f6328c7"));
    }
    return res.json();
  },

  async scanFileWithYara(filePath: string): Promise<YaraScanResult | YaraScanResponse> {
    const res = await fetch(`${apiBase}/yara/scan-file`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ filePath }),
    });
    if (!res.ok) {
      const err = await res.json();
      throw displayError(err.error || message("removed:m_c43297d2e74c9f6328c7"));
    }
    return res.json();
  },

  // Protobuf Schema API
  async getProtoStatus(): Promise<ProtoStatusResponse> {
    const res = await fetch(`${apiBase}/proto/status`);
    if (!res.ok) throw displayError(message("ui:m_f91c1c91291c21b87984"));
    return res.json();
  },

  async getProtoMessages(): Promise<ProtoMessagesResponse> {
    const res = await fetch(`${apiBase}/proto/messages`);
    if (!res.ok) throw displayError(message("ui:m_a796906cd7755f5684b2"));
    return res.json();
  },

  async addProtoSearchPath(path: string): Promise<ProtoMutationResponse> {
    const res = await fetch(`${apiBase}/proto/search-paths`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ path }),
    });
    if (!res.ok) {
      const err = await res.json();
      throw displayError(err.error || message("ui:m_0aa194158f5fad1632a2"));
    }
    return res.json();
  },

  async removeProtoSearchPath(path: string): Promise<ProtoMutationResponse> {
    const res = await fetch(`${apiBase}/proto/search-paths`, {
      method: 'DELETE',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ path }),
    });
    if (!res.ok) {
      const err = await res.json();
      throw displayError(err.error || message("ui:m_443e761a7486c9127840"));
    }
    return res.json();
  },

  async uploadProtoFiles(files: File[]): Promise<ProtoMutationResponse> {
    const formData = new FormData();
    for (const file of files) {
      formData.append('files', file);
    }
    const res = await fetch(`${apiBase}/proto/upload`, {
      method: 'POST',
      body: formData,
    });
    if (!res.ok) {
      const err = await res.json();
      throw displayError(err.error || message("ui:m_f8e877c74c2b6062c4cd"));
    }
    return res.json();
  },

  async addProtoMapping(port: number, messageType: string): Promise<ProtoMutationResponse> {
    const res = await fetch(`${apiBase}/proto/mappings`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ port, messageType }),
    });
    if (!res.ok) {
      const err = await res.json();
      throw displayError(err.error || message("ui:m_fc86d3dd2074eefd4f7e"));
    }
    return res.json();
  },

  async removeProtoMapping(port: number): Promise<ProtoMutationResponse> {
    const res = await fetch(`${apiBase}/proto/mappings`, {
      method: 'DELETE',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ port }),
    });
    if (!res.ok) {
      const err = await res.json();
      throw displayError(err.error || message("ui:m_02e55475da09fc526799"));
    }
    return res.json();
  },

  async setProtoPreferences(prefs: { showAlternatives: boolean }): Promise<ProtoMutationResponse> {
    const res = await fetch(`${apiBase}/proto/preferences`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(prefs),
    });
    if (!res.ok) {
      const err = await res.json();
      throw displayError(err.error || message("ui:m_7344ad3abb88eea8efc7"));
    }
    return res.json();
  },

  async recompileProtos(): Promise<ProtoMutationResponse> {
    const res = await fetch(`${apiBase}/proto/recompile`, { method: 'POST' });
    if (!res.ok) {
      const err = await res.json();
      throw displayError(err.error || message("ui:m_b9fbb1956ae0312c72e7"));
    }
    return res.json();
  },

  // Utility functions attached to API for convenience
  formatBytes,
  formatTimestamp,
  formatDuration,
  getBackendUrl,
  };
  captureClients.set(client, id => createApiWithBase(apiBase, id));
  return client;
}

/**
 * Type definition for the Netcap API client.
 * This type represents all methods available on the API client.
 */
export type NetcapApiClient = ReturnType<typeof createApiWithBase>;

const captureClients = new WeakMap<object, (captureId: string) => NetcapApiClient>();

/**
 * The same client with every capture request pinned to one capture
 * (`scope=<captureId>`), for actions on a row of a multi-capture view.
 * Without a capture, or for a client it did not create, returns `client`.
 */
export function apiForCapture<T extends NetcapApiClient>(client: T, captureId: string | undefined): T {
  const create = captureId ? captureClients.get(client) : undefined;
  return create ? create(captureId!) as T : client;
}

/** Lets a client merged from overrides keep scoping: the override methods are reapplied. */
export function inheritCaptureClient(merged: NetcapApiClient, base: NetcapApiClient, overrides: Partial<NetcapApiClient>): void {
  const create = captureClients.get(base);
  if (create) captureClients.set(merged, id => ({ ...create(id), ...overrides }) as NetcapApiClient);
}

/** A capture endpoint asked for one capture while several were selected (HTTP 409). */
export class SingleCaptureRequiredError extends Error {
  readonly code = 'single_capture_required';
  readonly status = 409;
  readonly presentation = message("ui:m_f847c3fb60912f4fbbb1");
  constructor(readonly serverMessage = '') {
    super(serverMessage || 'single_capture_required');
    this.name = 'SingleCaptureRequiredError';
  }
}

export function isSingleCaptureRequired(error: unknown): error is SingleCaptureRequiredError {
  return error instanceof SingleCaptureRequiredError || (!!error && typeof error === 'object' && (error as { code?: unknown }).code === 'single_capture_required');
}

/** Throws SingleCaptureRequiredError for a 409 single_capture_required response; other responses pass. */
export async function throwIfSingleCaptureRequired(res: Response): Promise<void> {
  if (res.status !== 409) return;
  let body: unknown;
  try { body = await res.clone().json(); } catch { return; }
  if (body && typeof body === 'object' && (body as { error?: unknown }).error === 'single_capture_required') {
    const text = (body as { message?: unknown }).message;
    throw new SingleCaptureRequiredError(typeof text === 'string' ? text : '');
  }
}

/**
 * Default API client using the default backend URL.
 * This is maintained for backwards compatibility - new code should use
 * useNetcapApi() hook which respects the configured backendUrl.
 */
export const api: NetcapApiClient = createApiWithBase(DEFAULT_API_BASE);

// Format bytes to human readable string
export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes)) return '—';
  if (Number.isSafeInteger(bytes)) return formatExactBytes(BigInt(bytes));
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB'];
  const exponent = bytes === 0 ? 0 : Math.min(units.length - 1, Math.max(0, Math.floor(Math.log(Math.abs(bytes)) / Math.log(1024))));
  return formatNumber(bytes / 1024 ** exponent, { maximumFractionDigits: 2 }) + ' ' + units[exponent];
}

// Format timestamp to human readable string
export function formatTimestamp(timestamp: number | string | bigint, unit: 'seconds' | 'milliseconds' | 'nanoseconds'): string {
  if (timestamp === 0 || timestamp === 0n || timestamp === '0' || timestamp === '') return '—';
  try {
    if (unit === 'nanoseconds' && typeof timestamp !== 'number') return formatTimestampNs(timestamp);
    if (unit === 'nanoseconds' && Number.isSafeInteger(timestamp)) return formatTimestampNs(BigInt(timestamp));
    // Legacy JSON numbers may already be rounded; do not invent a nine-digit fraction.
    const value = Number(timestamp);
    return formatDateTime(unit === 'nanoseconds' ? value / 1e6 : value, unit === 'seconds' ? 'seconds' : 'milliseconds');
  } catch { return '—'; }
}

export function formatDuration(seconds: number): string {
  if (!Number.isFinite(seconds)) return '—';
  const value = Math.abs(seconds);
  return value < 1 ? formatQuantity(seconds * 1000, 'ms') : value < 60 ? formatQuantity(seconds, 's') : value < 3600 ? formatQuantity(seconds / 60, 'min') : value < 86400 ? formatQuantity(seconds / 3600, 'h') : formatQuantity(seconds / 86400, 'd');
}
