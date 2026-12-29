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

package capture

import (
	"path/filepath"
	"time"

	"github.com/urfave/cli/v3"

	"github.com/dreadl0ck/netcap/internal/evidencelink"
)

// Global flag variables for helper functions
var (
	flagGenerateConfig                 bool
	flagGenerateElasticIndices         bool
	flagInput                          string
	flagMergePCAPNGSections            bool
	flagAllowPartialInput              bool
	flagStageInput                     bool
	flagInputScratchDir                string
	flagMetricsAddr                    string
	flagOutDir                         string
	flagTimeout                        time.Duration
	flagLabels                         string
	flagScatterDuration                time.Duration
	flagScatter                        bool
	flagPPS                            bool
	flagBPF                            string
	flagInclude                        string
	flagExclude                        string
	flagDecoders                       bool
	flagPrintProtocolOverview          bool
	flagInterface                      string
	flagCompress                       bool
	flagBuffer                         bool
	flagWorkers                        int
	flagPacketBuffer                   int
	flagAnalyzer                       string
	flagCPUProfile                     bool
	flagMemProfile                     bool
	flagIgnoreUnknown                  bool
	flagPromiscMode                    bool
	flagSnapLen                        int
	flagLiveBufferMB                   int
	flagTime                           bool
	flagBaseLayer                      string
	flagDecodeOptions                  string
	flagPayload                        bool
	flagCSV                            bool
	flagUNIX                           bool
	flagNull                           bool
	flagElastic                        bool
	flagElasticAddrs                   string
	flagElasticUser                    string
	flagElasticPass                    string
	flagBulkSizeGoPacket               int
	flagBulkSizeCustom                 int
	flagKibanaEndpoint                 string
	flagProto                          bool
	flagJSON                           bool
	flagContext                        bool
	flagHTTPShutdown                   bool
	flagMemBufferSize                  int
	flagListInterfaces                 bool
	flagQuiet                          bool
	flagPrintProgress                  bool
	flagFileStorage                    string
	flagFileConfig                     string
	flagReverseDNS                     bool
	flagLocalDNS                       bool
	flagMACDB                          bool
	flagJA4DB                          bool
	flagServiceDB                      bool
	flagGeolocationDB                  bool
	flagGeoProviders                   string
	flagDPI                            bool
	flagDPIModules                     string
	flagDPIWorkers                     int
	flagFreeOSMemory                   int
	flagReassembleConnections          bool
	flagFlowExports                    bool
	flagCaptureEvidence                bool
	flagRetainPackets                  bool
	flagPacketSegmentBytes             int64
	flagPacketRetentionBytes           int64
	flagFlowExportPorts                string
	flagTCPDebug                       bool
	flagSaveConns                      bool
	flagCalcEntropy                    bool
	flagLogErrors                      bool
	flagFlushevery                     int
	flagDefragIPv4                     bool
	flagChecksum                       bool
	flagNooptcheck                     bool
	flagIgnorefsmerr                   bool
	flagAllowmissinginit               bool
	flagModbusRTUEndpoints             string
	flagDNP3PointMap                   string
	flagHexdump                        bool
	flagWaitForConnections             bool
	flagWriteincomplete                bool
	flagStreamDecoderBufSize           int
	flagReassemblyDebug                bool
	flagYes                            bool
	flagDebug                          bool
	flagMemprofile                     string
	flagPprof                          string
	flagConnFlushInterval              int
	flagConnTimeOut                    time.Duration
	flagFlowFlushInterval              int
	flagFlowTimeOut                    time.Duration
	flagClosePendingTimeout            time.Duration
	flagCloseInactiveTimeout           time.Duration
	flagLiveMaintenanceInterval        time.Duration
	flagLiveFlushInterval              time.Duration
	flagConnectionSnapshotInterval     time.Duration
	flagConnectionSnapshotStrict       bool
	flagConnectionSnapshotPackets      uint64
	flagConnectionPrefix               int
	flagConnectionStatistics           bool
	flagConnectionV09Context           bool
	flagMLFeatures                     bool
	flagMLSchema                       string
	flagMLFeaturesNamed                bool
	flagMLFeaturesOut                  string
	flagObservationProfile             string
	flagUseRE2                         bool
	flagStopAfterHarvesterMatch        bool
	flagStopAfterServiceProbeMatch     bool
	flagStopAfterServiceCategoryMiss   bool
	flagIgnoreInitErrs                 bool
	flagDisableGenericVersionHarvester bool
	flagRemoveClosedStreams            bool
	flagEncode                         bool
	flagBannerSize                     int
	flagHarvesterBannerSize            int
	flagCustomCredsRegex               string
	flagHarvestersConfig               string
	flagStreamBufferSize               int
	flagNumStreamWorkers               int
	flagMaxStreamBytes                 int
	flagMaxBufferedPagesPerConnection  int
	flagMaxBufferedPagesTotal          int
	flagMaxRetainedTCPBytes            int64
	flagMaxRetainedReassemblyBytes     int64
	flagIncrementalHTTP                bool
	flagHTTPExchangeIDs                bool
	flagProtocolEvidence               bool
	flagDeviceProfileSnapshots         bool
	flagMaxRetainedTCPStateBytes       int64
	flagMaxAggregateStateBytes         int64
	flagAggregateScratchDir            string
	flagLinkProfiles                   string
	flagCaptureTimeIdleExpiry          bool
	flagCompressionBlockSize           int
	flagCompressionLevel               string
	flagHTTP                           string
	flagHTTPAssets                     string
	flagService                        bool
	flagServiceDataDir                 string
	flagServicePreloadDir              string
	flagServiceMaxFileSize             int64
	flagServiceMaxPerHour              int
	flagServiceMaxActivePerVisitor     int
	flagServiceMaxActive               int
	flagServiceAnalysisTimeout         time.Duration
	flagServiceMaxExtractedBytes       int64
	flagServiceMaxExtractedFiles       int
	flagServiceIssueRetention          time.Duration
	flagServiceExpiry                  int
	flagServiceCleanup                 int
	flagServiceMaxStorage              int64
	flagServiceMaxIssueStorage         int64
	flagServicePreloadLargestN         int
	flagServiceEnforceMaxSizePreload   bool
	flagFilter                         string
	flagRules                          string
	flagNetworkDetection               bool
	flagNetworkDetectionConfig         string
	flagEvidenceLinks                  evidencelink.Config
	flagDNSResolutionContext           bool
	flagApprovedWorkstations           string
	flagDev                            bool
	flagProtoSearchPaths               []string
	flagProtoShowAlternatives          bool
	flagProtoMessageTypes              []string
)

// setFlagsFromContext populates global flag variables from CLI context
func setFlagsFromContext(c *cli.Command) {
	flagGenerateConfig = c.Bool("gen-config")
	flagGenerateElasticIndices = c.Bool("gen-elastic-indices")
	flagInput = c.String("read")
	flagMergePCAPNGSections = c.Bool("pcapng-merge-sections")
	flagAllowPartialInput = c.Bool("allow-partial-input")
	flagStageInput = c.Bool("stage-input")
	flagInputScratchDir = c.String("input-scratch-dir")
	if flagInputScratchDir != "" {
		if absolute, err := filepath.Abs(flagInputScratchDir); err == nil {
			flagInputScratchDir = absolute
		}
	}
	flagMetricsAddr = c.String("metrics")
	flagOutDir = c.String("out")
	flagTimeout = c.Duration("timeout")
	flagLabels = c.String("labels")
	flagScatterDuration = c.Duration("scatter-duration")
	flagScatter = c.Bool("scatter")
	flagPPS = c.Bool("pps")
	flagBPF = c.String("bpf")
	flagInclude = c.String("include")
	flagExclude = c.String("exclude")
	flagDecoders = c.Bool("decoders")
	flagPrintProtocolOverview = c.Bool("overview")
	flagInterface = c.String("iface")
	flagCompress = c.Bool("compress")
	flagBuffer = c.Bool("buf")
	flagWorkers = c.Int("workers")
	flagPacketBuffer = c.Int("pbuf")
	flagAnalyzer = c.String("analyzer")
	flagCPUProfile = c.Bool("cpuprof")
	flagMemProfile = c.Bool("memprof")
	flagIgnoreUnknown = c.Bool("ignore-unknown")
	flagPromiscMode = c.Bool("promisc")
	flagSnapLen = c.Int("snaplen")
	flagLiveBufferMB = c.Int("live-buffer-mb")
	flagTime = c.Bool("time")
	flagBaseLayer = c.String("base")
	flagDecodeOptions = c.String("opts")
	flagPayload = c.Bool("payload")
	flagCSV = c.Bool("csv")
	flagUNIX = c.Bool("unix")
	flagNull = c.Bool("null")
	flagElastic = c.Bool("elastic")
	flagElasticAddrs = c.String("elastic-addrs")
	flagElasticUser = c.String("elastic-user")
	flagElasticPass = c.String("elastic-pass")
	flagBulkSizeGoPacket = c.Int("elastic-bulk-gopacket")
	flagBulkSizeCustom = c.Int("elastic-bulk-custom")
	flagKibanaEndpoint = c.String("kibana")
	flagProto = c.Bool("proto")
	flagJSON = c.Bool("json")
	flagContext = c.Bool("context")
	flagHTTPShutdown = c.Bool("http-shutdown")
	flagMemBufferSize = c.Int("membuf-size")
	flagListInterfaces = c.Bool("interfaces")
	flagQuiet = c.Bool("quiet")
	flagPrintProgress = c.Bool("progress")
	flagFileStorage = c.String("fileStorage")
	flagFileConfig = c.String("file-config")
	flagReverseDNS = c.Bool("reverse-dns")
	flagLocalDNS = c.Bool("local-dns")
	flagMACDB = c.Bool("macDB")
	flagJA4DB = c.Bool("ja4DB")
	flagServiceDB = c.Bool("serviceDB")
	flagGeolocationDB = c.Bool("geoDB")
	flagGeoProviders = c.String("geoProviders")
	flagDPI = c.Bool("dpi")
	flagDPIModules = c.String("dpi-modules")
	flagDPIWorkers = c.Int("dpi-workers")
	flagFreeOSMemory = c.Int("free-os-mem")
	flagReassembleConnections = c.Bool("reassemble-connections")
	flagFlowExports = c.Bool("flow-exports")
	flagCaptureEvidence = c.Bool("capture-evidence")
	flagRetainPackets = c.Bool("retain-packets")
	flagPacketSegmentBytes = c.Int64("packet-segment-mb") << 20
	flagPacketRetentionBytes = c.Int64("packet-retention-mb") << 20
	flagFlowExportPorts = c.String("flow-export-ports")
	flagTCPDebug = c.Bool("tcp-debug")
	flagSaveConns = c.Bool("conns")
	flagCalcEntropy = c.Bool("entropy")
	flagLogErrors = c.Bool("log-errors")
	flagFlushevery = c.Int("flushevery")
	flagDefragIPv4 = c.Bool("ip4defrag")
	flagChecksum = c.Bool("checksum")
	flagNooptcheck = c.Bool("nooptcheck")
	flagIgnorefsmerr = c.Bool("ignorefsmerr")
	flagAllowmissinginit = c.Bool("allowmissinginit")
	flagModbusRTUEndpoints = c.String("modbus-rtu-endpoints")
	flagDNP3PointMap = c.String("dnp3-point-map")
	flagHexdump = c.Bool("hexdump")
	flagWaitForConnections = c.Bool("wait-conns")
	flagWriteincomplete = c.Bool("writeincomplete")
	flagStreamDecoderBufSize = c.Int("sbuf-size")
	flagReassemblyDebug = c.Bool("reassembly-debug")
	flagYes = c.Bool("y")
	flagDebug = c.Bool("debug")
	flagMemprofile = c.String("memprofile")
	flagPprof = c.String("pprof")
	flagConnFlushInterval = c.Int("conn-flush-interval")
	flagConnTimeOut = c.Duration("conn-timeout")
	flagFlowFlushInterval = c.Int("flow-flush-interval")
	flagFlowTimeOut = c.Duration("flow-timeout")
	flagClosePendingTimeout = c.Duration("close-pending-timeout")
	flagCloseInactiveTimeout = c.Duration("close-inactive-timeout")
	flagLiveMaintenanceInterval = c.Duration("live-maintenance-interval")
	flagLiveFlushInterval = c.Duration("live-flush-interval")
	flagConnectionSnapshotInterval = c.Duration("connection-snapshot-interval")
	flagConnectionSnapshotStrict = c.Bool("connection-snapshot-strict")
	flagConnectionSnapshotPackets = c.Uint64("connection-snapshot-packets")
	flagConnectionPrefix = c.Int("connection-prefix")
	flagConnectionStatistics = c.Bool("connection-statistics")
	flagConnectionV09Context = c.Bool("connection-v09-context")
	flagMLFeatures = c.Bool("ml-features")
	flagMLSchema = c.String("ml-schema")
	flagMLFeaturesNamed = c.Bool("ml-features-named")
	flagMLFeaturesOut = c.String("ml-features-out")
	flagObservationProfile = c.String("observation-profile")
	flagUseRE2 = c.Bool("re2")
	flagStopAfterHarvesterMatch = c.Bool("stop-after-harvester-match")
	flagStopAfterServiceProbeMatch = c.Bool("stop-after-service-match")
	flagStopAfterServiceCategoryMiss = c.Bool("stop-after-service-category-miss")
	flagIgnoreInitErrs = c.Bool("ignore-init-errors")
	flagDisableGenericVersionHarvester = c.Bool("disable-generic-software-harvester")
	flagRemoveClosedStreams = c.Bool("remove-closed-streams")
	flagEncode = c.Bool("encode")
	flagBannerSize = c.Int("bsize")
	flagHarvesterBannerSize = c.Int("hbsize")
	flagCustomCredsRegex = c.String("reCustom")
	flagHarvestersConfig = c.String("harvesters-config")
	flagStreamBufferSize = c.Int("stream-buffer")
	flagNumStreamWorkers = c.Int("stream-workers")
	flagMaxStreamBytes = c.Int("max-stream-bytes")
	flagMaxBufferedPagesPerConnection = c.Int("max-buffered-pages-per-conn")
	flagMaxBufferedPagesTotal = c.Int("max-buffered-pages-total")
	flagMaxRetainedTCPBytes = c.Int64("max-retained-tcp-bytes")
	flagMaxRetainedReassemblyBytes = c.Int64("max-retained-reassembly-bytes")
	flagIncrementalHTTP = c.Bool("incremental-http")
	flagHTTPExchangeIDs = c.Bool("http-exchange-ids")
	flagProtocolEvidence = c.Bool("protocol-evidence")
	flagDeviceProfileSnapshots = c.Bool("device-profile-snapshots")
	flagMaxRetainedTCPStateBytes = c.Int64("max-retained-tcp-state-bytes")
	flagMaxAggregateStateBytes = c.Int64("max-aggregate-state-bytes")
	flagAggregateScratchDir = c.String("aggregate-scratch-dir")
	if flagAggregateScratchDir != "" {
		if absolute, err := filepath.Abs(flagAggregateScratchDir); err == nil {
			flagAggregateScratchDir = absolute
		}
	}
	flagLinkProfiles = c.String("link-profiles")
	if flagLinkProfiles != "" {
		if absolute, err := filepath.Abs(flagLinkProfiles); err == nil {
			flagLinkProfiles = absolute
		}
	}
	flagCaptureTimeIdleExpiry = c.Bool("capture-time-idle-expiry")
	flagCompressionBlockSize = c.Int("compression-block-size")
	flagCompressionLevel = c.String("compression-level")
	flagHTTP = c.String("http")
	flagHTTPAssets = c.String("http-assets")
	flagService = c.Bool("service")
	if flagService && !c.IsSet("http") {
		flagHTTP = "localhost:8080"
	}
	flagServiceDataDir = c.String("service-data-dir")
	flagServicePreloadDir = c.String("service-preload-dir")
	flagServiceMaxFileSize = c.Int64("service-max-file-size")
	flagServiceMaxPerHour = c.Int("service-max-per-hour")
	flagServiceMaxActivePerVisitor = c.Int("service-max-active-per-visitor")
	flagServiceMaxActive = c.Int("service-max-active")
	flagServiceAnalysisTimeout = c.Duration("service-analysis-timeout")
	flagServiceMaxExtractedBytes = c.Int64("service-max-extracted-bytes")
	flagServiceMaxExtractedFiles = c.Int("service-max-extracted-files")
	flagServiceIssueRetention = c.Duration("service-issue-retention")
	flagServiceExpiry = c.Int("service-expiry")
	flagServiceCleanup = c.Int("service-cleanup")
	flagServiceMaxStorage = c.Int64("service-max-storage")
	flagServiceMaxIssueStorage = c.Int64("service-max-issue-storage")
	flagServicePreloadLargestN = c.Int("service-preload-largest-n")
	flagServiceEnforceMaxSizePreload = c.Bool("service-enforce-max-size-preload")
	flagFilter = c.String("filter")
	flagRules = c.String("rules")
	flagNetworkDetection = c.Bool("network-detection")
	flagNetworkDetectionConfig = c.String("network-detection-config")
	flagDNSResolutionContext = c.Bool("dns-resolution-context")
	flagEvidenceLinks = evidencelink.Config{Enabled: c.Bool("evidence-links"), WindowNS: int64(c.Duration("evidence-links-window")), MaxRecords: c.Int64("evidence-links-max-records"), MaxLinks: int(c.Int("evidence-links-max-links"))}
	flagApprovedWorkstations = c.String("approved-workstations")
	flagDev = c.Bool("dev")
	flagProtoSearchPaths = c.StringSlice("proto-paths")
	flagProtoShowAlternatives = c.Bool("proto-show-alternatives")
	flagProtoMessageTypes = c.StringSlice("proto-message-types")
}
