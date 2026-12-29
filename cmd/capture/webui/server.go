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

package webui

import (
	"compress/gzip"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	stdio "io"
	"io/fs"
	"log"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dreadl0ck/netcap/defaults"
	behaviorcommand "github.com/dreadl0ck/netcap/internal/behavior/command"
	"github.com/dreadl0ck/netcap/internal/collector"
	"github.com/dreadl0ck/netcap/internal/decoder/config"
	decoderutils "github.com/dreadl0ck/netcap/internal/decoder/utils"
	"github.com/dreadl0ck/netcap/internal/evidence"
	"github.com/dreadl0ck/netcap/internal/evidencelink"
	"github.com/dreadl0ck/netcap/internal/filter"
	"github.com/dreadl0ck/netcap/internal/mcp/bindings"
	"github.com/dreadl0ck/netcap/internal/netio"
	"github.com/dreadl0ck/netcap/internal/protocoltest"
	"github.com/dreadl0ck/netcap/internal/rules"
	"github.com/dreadl0ck/netcap/internal/utils"
	"github.com/dustin/go-humanize"
)

// ProcessingStats represents live processing statistics
type ProcessingStats struct {
	CurrentFile      string  `json:"currentFile"`
	FileIndex        int     `json:"fileIndex"`
	TotalFiles       int     `json:"totalFiles"`
	PacketsProcessed int64   `json:"packetsProcessed"`
	TotalPackets     int64   `json:"totalPackets"`
	ProgressPercent  float64 `json:"progressPercent"`
	PacketsPerSecond int64   `json:"packetsPerSecond"`
	ProfilesCount    int     `json:"profilesCount"`
	ServicesCount    int     `json:"servicesCount"`
	LastUpdate       int64   `json:"lastUpdate"`

	// Service mode specific fields
	QueueLength   int   `json:"queueLength"`   // Number of jobs waiting in queue
	JobsScheduled int64 `json:"jobsScheduled"` // Total jobs scheduled
	JobsProcessed int64 `json:"jobsProcessed"` // Total jobs completed
}

// FileError represents an error that occurred during file processing
type FileError struct {
	InputFile    string `json:"inputFile"`
	Error        string `json:"error"`
	Timestamp    int64  `json:"timestamp"`
	ErrorLogPath string `json:"errorLogPath,omitempty"` // Path to detailed error log file
}

// RuntimeConfig holds the actual runtime configuration values passed from the capture package
// This allows the webUI to display the actual values the application was started with
type RuntimeConfig struct {
	OperatorBindingsFile *string `json:"-"`
	OperatorNetwork      *bool   `json:"-"`
	// DisableInjectionAPI leaves the /api/injection-* routes unregistered.
	DisableInjectionAPI bool `json:"-"`
	Behavior            *BehaviorOptions
	// Features holds startup state of optional features by name; a missing
	// name means enabled. See features.go.
	Features      map[string]bool
	EvidenceLinks *evidencelink.Config
	// Branding
	LogoSubText string // Custom label shown below NETCAP logo (overrides LOCAL/SERVICE)

	// Input/Output
	Compress bool
	Buffer   bool

	// Performance
	Workers      int
	PacketBuffer int
	MemBufSize   int

	// Network Capture
	Interface   string
	PromiscMode bool
	SnapLen     int

	// Decoders
	BaseLayer     string
	DecodeOptions string
	Payload       bool
	Context       bool
	DPIModules    string

	// Database/Enrichment
	MacDB        bool
	ServiceDB    bool
	GeoDB        bool
	GeoProviders string
	ReverseDNS   bool
	LocalDNS     bool

	// TCP Reassembly
	ReassembleConnections      bool
	FlowExports                bool
	CaptureEvidence            bool
	RetainPackets              bool
	PacketSegmentBytes         int64
	PacketRetentionBytes       int64
	FlowExportPorts            string
	FlushEvery                 int
	Checksum                   bool
	NoOptCheck                 bool
	IgnoreFSMErr               bool
	AllowMissingInit           bool
	ModbusRTUEndpoints         string
	DNP3PointMap               string
	ClosePendingTimeout        time.Duration
	CloseInactiveTimeout       time.Duration
	LiveMaintenanceInterval    time.Duration
	LiveFlushInterval          time.Duration
	MaxRetainedTCPBytes        int64
	MaxRetainedReassemblyBytes int64
	IncrementalHTTP            bool
	LiveHTTPContext            bool
	MaxRetainedTCPStateBytes   int64
	MaxAggregateStateBytes     int64
	LinkProfilesPath           string
	CaptureTimeIdleExpiry      bool

	// What traffic models need in Connection records: snapshots at capture-time
	// intervals, and the L2, DNS name and peer context. An interval also turns
	// on DNS resolution context. Both apply to live captures and to
	// RecordConnectionSnapshots. A file analysis keeps one record per
	// connection, because its readers add them up.
	ConnectionSnapshotInterval time.Duration
	ConnectionV09Context       bool

	// Output Format
	Proto bool
	JSON  bool
	CSV   bool

	// Elastic
	Elastic      bool
	ElasticAddrs string
	ElasticUser  string

	// Advanced
	IgnoreUnknown     bool
	FreeOSMemory      int
	ConnFlushInterval int
	ConnTimeout       time.Duration
	FlowFlushInterval int
	FlowTimeout       time.Duration

	// Stream processing
	Entropy    bool
	TCPDebug   bool
	SaveConns  bool
	DefragIPv4 bool
	HexDump    bool
	BannerSize int
}

type BehaviorOptions = behaviorcommand.Options

// Server represents the web UI HTTP server
type Server struct {
	localAccessToken     string
	addr                 string
	outDir               string
	baseOutDir           string // Original output directory for multi-file mode
	inputFiles           []string
	assetsPath           string
	httpServer           *http.Server
	mu                   sync.RWMutex
	geoProvidersOverride string
	isProcessing         bool
	processingWork       int
	preparingNonblocking int
	postCapturePhases    map[string]string
	// timelineMetadataBudget overrides the per-build timeline metadata budget
	// for post-analysis indexing; zero selects the default.
	timelineMetadataBudget int64
	processingStopping     bool
	issueStorageMu         sync.Mutex // Held from the storage check until a report is stored
	enqueueMu              sync.RWMutex
	isLiveMode             bool                 // Whether in live capture mode
	stopCapture            context.CancelFunc   // Function to stop live capture
	activeInputFile        string               // Currently selected input file for viewing
	completedFiles         map[string]bool      // Tracks which files have completed processing
	processingStats        ProcessingStats      // Live processing statistics
	fileErrors             map[string]FileError // Tracks errors for each file
	failedReproductions    map[string]failedReproduction
	debugLogging           bool                           // Runtime debug logging state
	payloadCapture         bool                           // Runtime payload capture state (default false)
	features               *featureSet                    // Optional feature toggles shown in Settings
	dpiConfigured          bool                           // Whether DPI was configured at startup (via -dpi flag)
	runtimeConfig          *RuntimeConfig                 // Actual runtime configuration values from flags
	collector              CollectorInterface             // Reference to collector for runtime config changes
	uploadCallback         UploadCallbackFunc             // Function to call when files are uploaded
	fileBPFFilters         map[string]string              // Tracks BPF filter used for each file
	fileOutputDirs         map[string]string              // Tracks actual output directory for each file
	fileProcessingTime     map[string]float64             // Tracks processing time in seconds for each file
	fileCoverage           map[string]string              // Partial-coverage reason per completed file
	dpiPreferences         map[string]*UserDPIPreferences // DPI preferences per user IP
	reportedIssues         map[string]bool                // Tracks which file hashes have had issues reported
	fileIDToPath           map[string]string              // Maps file IDs to file paths (local mode)
	fileHashes             map[string]fileHashEntry       // Input content hashes (local file IDs) by path
	childAnalyses          map[string]childAnalysis
	localUploads           map[string]localUpload
	devMode                bool // Development mode: use current binary instead of "net"

	// Rules cache
	rulesConfig      any // Cached rules config (uses rules.Config type to avoid circular import)
	rulesConfigMutex sync.RWMutex

	// dashboardsFolderOverride lets tests pin the on-disk dashboards folder to
	// a temp directory without depending on the host's user-config dir. Empty in
	// production.
	dashboardsFolderOverride string

	// Service mode fields (nil in local mode)
	isServiceMode        bool              // Flag to differentiate modes
	sessionManager       *SessionManager   // Session manager (nil in local mode)
	serviceConfig        *ServiceConfig    // Service configuration (nil in local mode)
	activeUploads        int               // Protected by mu
	addressUploads       map[string]int    // Protected by mu
	jobQueue             chan *AnalysisJob // Job queue (nil in local mode)
	shutdownChan         chan struct{}     // Shutdown channel for graceful shutdown
	shutdownOnce         sync.Once         // Ensure shutdown channel is only closed once
	wg                   sync.WaitGroup    // Track background workers
	jobsScheduled        int64             // Total number of jobs scheduled (atomic counter)
	captureDispatchDepth atomic.Int64
	captureQueueSlots    chan struct{}
	jobsProcessed        int64        // Total number of jobs processed (atomic counter)
	currentJobMutex      sync.RWMutex // Mutex for currentProcessingJob
	currentProcessing    *AnalysisJob // Currently processing job (service mode only)
	auxiliaryProcessing  *AnalysisJob // protected by currentJobMutex
	captureProcesses     [captureProcessKinds]*os.Process
	inProcessCapture     sync.Mutex // decoders share package state
	currentCmdMutex      sync.Mutex
	alertStreams         int // protected by mu
	ownedLive            *ownedLiveCapture
	ownedLiveStarting    bool
	liveInputs           map[string]*ownedLiveCapture
	liveRunner           func(context.Context, []string, string) (func() error, error)
	liveSessions         map[string]*liveSession // continuous captures by session ID
	liveRotationPoll     time.Duration           // part size poll; tests shorten it
	livePartDuration     time.Duration           // overrides partMinutes in tests
	liveRates            map[string]liveRateSample
	tlsAnalyzer          func(context.Context, string, string, int) (protocoltest.TLSCaptureResult, error)
	mcpCleanup           func()
	mcpAdminToken        *string
	sourceAnalysisSlots  chan struct{}
	operatorBindings     *bindings.Manager
}

// UploadCallbackFunc is called when files are uploaded via the web UI
type UploadCallbackFunc func(filePath string) error

// CollectorInterface defines the methods we need from the Collector
type CollectorInterface interface {
	SetLogLevel(debug bool)
	ReloadRulesEngine() error
	// Live statistics methods
	GetCurrentPacketCount() int64
	GetTotalPacketCount() int64
	GetPacketsPerSecond() int64
	GetProfilesCount() int
	GetServicesCount() int
}

// NewServer creates a new web UI server
func NewServer(addr, outDir string, inputFiles []string, assetsPath string, debugLogging bool, dpiConfigured bool, isServiceMode bool, serviceConfig *ServiceConfig, runtimeConfig *RuntimeConfig, devMode bool) *Server {
	log.Printf("[WebUI] NewServer called with outDir=%s, numInputFiles=%d, devMode=%v", outDir, len(inputFiles), devMode)

	// Load the approved engineering-workstation allowlist (CISA AA26-231A S7
	// PLC hunt discriminator) from NC_APPROVED_WORKSTATIONS if set. The webui
	// server performs post-hoc rule evaluation, so the IsApprovedWorkstation()
	// helper must be populated in whichever process runs the server. This is
	// idempotent and complements the -approved-workstations CLI flag; it also
	// covers entrypoints that do not go through the capture command (e.g. MCP).
	if p := os.Getenv("NC_APPROVED_WORKSTATIONS"); p != "" {
		if err := filter.LoadApprovedWorkstationsFromFile(p); err != nil {
			log.Printf("[WebUI] failed to load approved workstations from %s: %v", p, err)
		} else {
			log.Printf("[WebUI] loaded approved workstations from %s", p)
		}
	}

	var initialFeatures map[string]bool
	if runtimeConfig != nil {
		initialFeatures = runtimeConfig.Features
	}
	s := &Server{
		features:           newFeatureSet(initialFeatures),
		addr:               addr,
		outDir:             outDir,
		baseOutDir:         outDir,
		inputFiles:         inputFiles,
		assetsPath:         assetsPath,
		dpiConfigured:      dpiConfigured,
		runtimeConfig:      runtimeConfig,
		completedFiles:     make(map[string]bool),
		fileErrors:         make(map[string]FileError),
		fileBPFFilters:     make(map[string]string),
		fileOutputDirs:     make(map[string]string),
		fileProcessingTime: make(map[string]float64),
		dpiPreferences:     make(map[string]*UserDPIPreferences),
		reportedIssues:     make(map[string]bool),
		fileIDToPath:       make(map[string]string),
		processingStats: ProcessingStats{
			TotalFiles: len(inputFiles),
		},
		debugLogging:  debugLogging,
		isServiceMode: isServiceMode,
		serviceConfig: serviceConfig,
		devMode:       devMode,
	}
	if !isServiceMode {
		s.localAccessToken = rand.Text()
	}

	log.Printf("[WebUI] Server initialized: outDir=%s, baseOutDir=%s", s.outDir, s.baseOutDir)

	// Initialize service mode components if enabled
	if isServiceMode && serviceConfig != nil {
		s.sessionManager = NewSessionManager(
			serviceConfig.MaxAnalysisHour,
			serviceConfig.SessionExpiry,
			serviceConfig.MaxIssueReportsPerDay,
		)
		s.sessionManager.maxActivePerVisitor = serviceConfig.MaxActivePerVisitor
		s.sessionManager.maxActiveAnalyses = serviceConfig.MaxActiveAnalyses
		s.jobQueue = make(chan *AnalysisJob, 1000)
		s.captureQueueSlots = make(chan struct{}, cap(s.jobQueue))
		s.shutdownChan = make(chan struct{})

		// In service mode, ensure data directory exists
		if err := os.MkdirAll(serviceConfig.DataDir, 0755); err != nil {
			log.Printf("[Server] Warning: Failed to create data directory: %v", err)
		}

		// Create subdirectories
		uploadsDir := filepath.Join(serviceConfig.DataDir, "uploads")
		resultsDir := filepath.Join(serviceConfig.DataDir, "results")

		if err := os.MkdirAll(uploadsDir, 0777); err != nil {
			log.Printf("[Server] Warning: Failed to create uploads directory: %v", err)
		}

		if err := os.MkdirAll(resultsDir, 0777); err != nil {
			log.Printf("[Server] Warning: Failed to create results directory: %v", err)
		}

		log.Printf("[Server] Service mode enabled with data directory: %s", serviceConfig.DataDir)
		if err := s.discoverServiceChildren(resultsDir); err != nil {
			log.Printf("[WebUI] Service child discovery failed: %v", err)
		}

		// Restore sessions from disk (persist sessions across restarts)
		// pcapsDir := filepath.Join(serviceConfig.DataDir, "pcaps")
		// if err := s.sessionManager.RestoreSessionsFromDisk(resultsDir, pcapsDir, uploadsDir); err != nil {
		// 	log.Printf("[Server] Warning: Failed to restore sessions from disk: %v", err)
		// }
	} else {
		// Initialize job queue for local mode as well (for upload processing)
		s.jobQueue = make(chan *AnalysisJob, 100)
		s.captureQueueSlots = make(chan struct{}, cap(s.jobQueue))
		s.shutdownChan = make(chan struct{})
		log.Printf("[WebUI] Local mode: job queue initialized for upload processing")
		if err := s.discoverLocalChildren(); err != nil {
			log.Printf("[WebUI] Child discovery failed: %v", err)
		}
	}

	return s
}

// loadPreloadedPcaps scans the pcaps directory and queues preloaded pcap files for analysis
func (s *Server) loadPreloadedPcaps() {
	if !s.isServiceMode || s.serviceConfig == nil {
		return
	}

	pcapsDir := s.serviceConfig.PreloadDir
	if pcapsDir == "" {
		pcapsDir = filepath.Join(s.serviceConfig.DataDir, "pcaps")
	}

	// Check if pcaps directory exists
	if _, err := os.Stat(pcapsDir); os.IsNotExist(err) {
		log.Printf("[Server] Pcaps directory does not exist: %s (skipping preloaded pcaps)", pcapsDir)
		return
	}

	// Ensure results directory exists with proper permissions
	resultsBaseDir := filepath.Join(s.serviceConfig.DataDir, "results")
	if err := os.MkdirAll(resultsBaseDir, 0777); err != nil {
		log.Printf("[Server] Failed to ensure results directory exists: %v", err)
		return
	}

	// Read all files in the pcaps directory
	files, err := os.ReadDir(pcapsDir)
	if err != nil {
		log.Printf("[Server] Failed to read pcaps directory with initial pcaps: %v", err)
		return
	}

	// First pass: collect all valid pcap files with their sizes
	type pcapFileInfo struct {
		filename string
		path     string
		size     int64
		modTime  time.Time
	}
	var pcapFiles []pcapFileInfo
	var skippedCount int

	for _, file := range files {
		select {
		case <-s.shutdownChan:
			return
		default:
		}
		if file.IsDir() {
			continue
		}

		filename := file.Name()
		ext := strings.ToLower(filepath.Ext(filename))

		// Only process .pcap and .pcapng files
		if ext != ".pcap" && ext != ".pcapng" {
			continue
		}

		inputPath := filepath.Join(pcapsDir, filename)

		// Get file info
		fileInfo, err := file.Info()
		if err != nil {
			log.Printf("[Server] Failed to get file info for %s: %v", filename, err)
			continue
		}

		// Check if file size exceeds the configured maximum (only if enforce flag is set)
		fileSize := fileInfo.Size()
		if s.serviceConfig.EnforceMaxSizePreload && s.serviceConfig.MaxFileSize > 0 && fileSize > s.serviceConfig.MaxFileSize {
			log.Printf("[Server] Skipping preloaded pcap %s: file size %d bytes exceeds maximum allowed size of %d bytes (%.2f MB > %.2f MB)",
				filename, fileSize, s.serviceConfig.MaxFileSize,
				float64(fileSize)/(1024*1024), float64(s.serviceConfig.MaxFileSize)/(1024*1024))
			skippedCount++
			continue
		}

		pcapFiles = append(pcapFiles, pcapFileInfo{
			filename: filename,
			path:     inputPath,
			size:     fileSize,
			modTime:  fileInfo.ModTime(),
		})
	}

	// Sort pcap files by size (largest first) to select the N largest
	sort.Slice(pcapFiles, func(i, j int) bool {
		return pcapFiles[i].size > pcapFiles[j].size
	})

	// If PreloadLargestN is set and > 0, keep only the N largest files
	originalCount := len(pcapFiles)
	if s.serviceConfig.PreloadLargestN > 0 && len(pcapFiles) > s.serviceConfig.PreloadLargestN {
		pcapFiles = pcapFiles[:s.serviceConfig.PreloadLargestN]
		log.Printf("[Server] Selected %d largest files from %d total files", s.serviceConfig.PreloadLargestN, originalCount)
	}

	// Now reverse the order to process smallest first (for faster initial results in UI)
	sort.Slice(pcapFiles, func(i, j int) bool {
		return pcapFiles[i].size < pcapFiles[j].size
	})

	if skippedCount > 0 {
		if s.serviceConfig.EnforceMaxSizePreload {
			log.Printf("[Server] Found %d preloaded pcap files (skipped %d files exceeding max size of %.2f MB), processing smallest first for faster UI results",
				len(pcapFiles), skippedCount, float64(s.serviceConfig.MaxFileSize)/(1024*1024))
		} else {
			log.Printf("[Server] Found %d preloaded pcap files, processing smallest first for faster UI results", len(pcapFiles))
		}
	} else {
		log.Printf("[Server] Found %d preloaded pcap files, processing smallest first for faster UI results", len(pcapFiles))
	}

	// Load BPF filter from saved configuration (shared across all preloaded pcaps)
	bpfConfig := s.loadBPFConfig()

	// Second pass: process files in order of size (smallest first)
	preloadedCount := 0
	for _, pcapFile := range pcapFiles {
		select {
		case <-s.shutdownChan:
			return
		default:
		}
		// Generate session ID for this preloaded pcap
		sessionID := generateSessionID()

		// Create results directory for this preloaded pcap
		resultsDir := filepath.Join(s.serviceConfig.DataDir, "results", sessionID)
		if err := os.MkdirAll(resultsDir, 0777); err != nil {
			log.Printf("[Server] Failed to create results directory for preloaded pcap %s: %v (check permissions on %s)",
				pcapFile.filename, err, filepath.Join(s.serviceConfig.DataDir, "results"))
			continue
		}

		// Create session info
		shareURL := fmt.Sprintf("/view/%s", sessionID)
		session := &SessionInfo{
			SessionID:       sessionID,
			IP:              "system", // Special IP for preloaded pcaps
			UploadTimestamp: pcapFile.modTime,
			InputFile:       pcapFile.path,
			InputFilename:   pcapFile.filename,
			InputFileSize:   pcapFile.size,
			OutputDir:       resultsDir,
			Status:          StatusQueued,
			ResultsReady:    false,
			ShareUrl:        shareURL,
			IsPreloaded:     true,
			BPFFilter:       bpfConfig.Filter, // Store BPF filter in session
			IncludeDecoders: "",
			ExcludeDecoders: "",
		}

		// Add session to manager (preloaded sessions don't count against IP limits)
		s.sessionManager.AddSession(session)

		// Save session metadata to disk
		if err := s.sessionManager.SaveSessionMetadata(sessionID); err != nil {
			log.Printf("[Server] Warning: Failed to save session metadata for %s: %v", sessionID, err)
		}

		// Queue analysis job
		job := &AnalysisJob{
			SessionID:       sessionID,
			InputFile:       pcapFile.path,
			OutputDir:       resultsDir,
			EnableDPI:       s.configuredDPI(),
			BPFFilter:       bpfConfig.Filter,
			IncludeDecoders: "",
			ExcludeDecoders: "",
		}

		if err := s.enqueueAnalysis(job, true); err != nil {
			s.recordAnalysisFailure(job, err.Error(), "")
			return
		}
		preloadedCount++

		//log.Printf("[Server] Queued preloaded pcap: %s (session: %s, size: %d bytes)", pcapFile.filename, sessionID, pcapFile.size)
	}

	if preloadedCount > 0 {
		log.Printf("[Server] Queued %d preloaded pcap file(s) for analysis", preloadedCount)
	} else {
		log.Printf("[Server] No preloaded pcap files found in %s", pcapsDir)
	}
}

// Start starts the HTTP server in a goroutine
func (s *Server) Start() error {
	if err := s.initOperatorBindings(); err != nil {
		return err
	}
	listener, err := net.Listen("tcp", s.addr)
	if err != nil {
		return err
	}
	if host, port, err := net.SplitHostPort(s.addr); err == nil && port == "0" {
		_, boundPort, _ := net.SplitHostPort(listener.Addr().String())
		s.addr = net.JoinHostPort(host, boundPort)
	}
	mux := http.NewServeMux()
	s.registerRoutes(mux)
	s.serve(listener, mux)
	return nil
}

// registerRoutes adds every endpoint of the server to mux.
func (s *Server) registerRoutes(mux routeRegistrar) {
	// API endpoints
	s.handleAPI(mux, "/api/status", s.handleStatus)
	s.handleAPI(mux, "/api/mcp/operator/bindings", s.handleOperatorBindings)
	s.handleAPI(mux, "/api/mcp/operator/sensor", s.handleSensorBinding)
	s.handleAPI(mux, "/api/mcp/operator/sensor-archive", s.handleSensorArchive)
	s.handleAPI(mux, "/api/mcp/operator/delivery", s.handleAlertDeliveryBinding)
	s.handleAPI(mux, "/api/live-capture", s.handleOwnedLiveCapture)
	s.handleAPI(mux, "/api/stats", s.handleStats)
	s.handleAPI(mux, "/api/audit-stats", s.handleAuditStats)
	s.handleAPI(mux, "/api/showcase-story", s.handleShowcaseStory)
	s.handleAPI(mux, "/api/menu-counts", s.handleMenuCounts)
	s.handleAPI(mux, "/api/files/input", s.handleInputFiles)
	s.handleAPI(mux, "/api/files/input/download/", s.handleDownloadInputFile)
	s.handleAPI(mux, "/api/files/audit", s.handleAuditFiles)
	s.handleAPI(mux, "/api/files/audit/filtered", s.handleAuditFilesFiltered)
	s.handleAPI(mux, "/api/files/logs", s.handleLogFiles)
	s.handleAPI(mux, "/api/download/", s.handleDownloadAllAuditRecords)
	s.handleAPI(mux, "/api/audit/", s.handleAuditRecords)
	s.handleAPI(mux, "/api/timeline/meta", s.handleTimelineMeta)
	s.handleAPI(mux, "/api/timeline/events", s.handleTimelineEvents)
	s.handleAPI(mux, "/api/timeline/buckets", s.handleTimelineBuckets)
	s.handleAPI(mux, "/api/timeline/record", s.handleTimelineRecord)
	s.handleAPI(mux, "/api/logs/", s.handleLogContent)
	s.handleAPI(mux, "/api/error-log/", s.handleErrorLogContent)
	s.handleAPI(mux, "/api/set-directory", s.handleSetDirectory)
	s.handleAPI(mux, "/api/reanalyze", s.handleReanalyze)
	s.handleAPI(mux, "/api/version", s.handleVersion)
	s.handleAPI(mux, "/api/enrichment/attribution", s.handleEnrichmentAttribution)
	s.handleAPI(mux, "/api/hyperscan", s.handleHyperscanInfo)
	s.handleAPI(mux, "/api/config", s.handleConfig)
	s.handleAPI(mux, "/api/analysis/settings", s.handleAnalysisSettings)
	s.handleAPI(mux, "/api/config/debug", s.handleDebugToggle)
	s.handleAPI(mux, "/api/config/payload", s.handlePayloadToggle)
	s.handleAPI(mux, "/api/config/bpf", s.handleBPFConfig)
	s.handleAPI(mux, "/api/rules", s.handleRules)
	s.handleAPI(mux, "/api/rules/offline/packs", s.handleOfflinePacks)
	s.handleAPI(mux, "/api/artifact-analysis", s.handleArtifactAnalysis)
	s.handleAPI(mux, "/api/rules/offline/validate", s.handleOfflineValidate)
	s.handleAPI(mux, "/api/rules/offline/execute", s.handleOfflineExecute)
	s.handleAPI(mux, "/api/rules/offline/evaluations", s.handleOfflineEvaluations)
	s.handleAPI(mux, "/api/rules/execute", s.handleExecuteRule)
	s.handleAPI(mux, "/api/rules/execute-all", s.handleExecuteAllRules)
	s.handleAPI(mux, "/api/rules/", s.handleRule)
	s.handleAPI(mux, "/api/rule-sets", s.handleRuleSets)
	s.handleAPI(mux, "/api/rule-sets/", s.handleRuleSet)
	s.handleAPI(mux, "/api/alerts", s.handleAlerts)
	s.handleAPI(mux, "/api/behavior", s.handleBehavior)
	s.handleAPI(mux, "/api/network-detection", s.handleNetworkDetection)
	s.handleAPI(mux, "/api/features", s.handleFeatures)
	s.handleAPI(mux, "/api/evidence/related", s.handleEvidenceRelated)
	s.handleAPI(mux, "/api/evidence/{id}/related", s.handleEvidenceRelated)
	s.handleAPI(mux, "/api/behavior/health", s.handleBehaviorHealth)
	s.handleAPI(mux, "/api/behavior/asset", s.handleBehaviorAsset)
	s.handleAPI(mux, "/api/behavior/records", s.handleBehaviorRecords)
	s.handleAPI(mux, "/api/behavior/change", s.handleBehaviorChange)
	s.handleAPI(mux, "/api/behavior/topology", s.handleBehaviorTopology)
	s.handleAPI(mux, "/api/alerts/stream", s.handleAlertsStream)
	s.handleAPI(mux, "/api/alerts/grouped", s.handleGroupedAlerts)
	s.handleAPI(mux, "/api/alerts/stats", s.handleAlertStats)
	s.handleAPI(mux, "/api/alerts/clear", s.handleClearAlerts)
	s.handleAPI(mux, "/api/alerts/resolve", s.handleResolveAlert)
	s.handleAPI(mux, "/api/alerts/unresolve", s.handleUnresolveAlert)
	s.handleAPI(mux, "/api/extracted-files", s.handleExtractedFiles)
	s.handleAPI(mux, "/api/extracted-files/download-all", s.handleDownloadAllExtractedFiles)
	s.handleAPI(mux, "/api/extracted-files/download/", s.handleDownloadExtractedFile)
	s.handleAPI(mux, "/api/extracted-files/content/", s.handleExtractedFileContent)
	s.handleAPI(mux, "/api/error-logs", s.handleErrorLogFiles)
	s.handleAPI(mux, "/api/error-logs/aggregated", s.handleAggregatedErrors)
	s.handleAPI(mux, "/api/decoders/config", s.handleDecoderConfig)
	s.handleAPI(mux, "/api/decoders/config/list", s.handleListDecoderConfigs)
	s.handleAPI(mux, "/api/decoders/config/load", s.handleLoadDecoderConfig)
	s.handleAPI(mux, "/api/decoders/config/upload", s.handleUploadDecoderConfig)
	s.handleAPI(mux, "/api/decoders/config/delete", s.handleDeleteDecoderConfig)
	s.handleAPI(mux, "/api/decoders/config/save-as", s.handleSaveDecoderConfigAs)
	s.handleAPI(mux, "/api/decoders/", s.handleDecodersRouter) // Custom router for decoder endpoints
	s.handleAPI(mux, "/api/decoders", s.handleDecoders)
	s.handleAPI(mux, "/api/proto/status", s.handleProtoStatus)
	s.handleAPI(mux, "/api/proto/messages", s.handleProtoMessages)
	s.handleAPI(mux, "/api/proto/search-paths", s.handleProtoSearchPaths)
	s.handleAPI(mux, "/api/proto/upload", s.handleProtoUpload)
	s.handleAPI(mux, "/api/proto/mappings", s.handleProtoMappings)
	s.handleAPI(mux, "/api/proto/preferences", s.handleProtoPreferences)
	s.handleAPI(mux, "/api/proto/recompile", s.handleProtoRecompile)
	s.handleAPI(mux, "/api/harvesters", s.handleHarvesters)
	s.handleAPI(mux, "/api/harvesters/config", s.handleHarvestersConfig)
	s.handleAPI(mux, "/api/harvesters/presets", s.handleHarvestersPresets)
	s.handleAPI(mux, "/api/harvesters/presets/save", s.handleSaveHarvesterPreset)
	s.handleAPI(mux, "/api/harvesters/presets/load", s.handleLoadHarvesterPreset)
	s.handleAPI(mux, "/api/harvesters/presets/delete", s.handleDeleteHarvesterPreset)
	s.handleAPI(mux, "/api/harvesters/presets/upload", s.handleUploadHarvesterPreset)
	s.handleAPI(mux, "/api/harvesters/presets/download", s.handleDownloadHarvesterPreset)
	s.handleAPI(mux, "/api/system-info", s.handleSystemInfo)
	registerEditionRoutes(mux, s)

	// Upload handler: service mode vs local mode
	if s.isServiceMode {
		s.handleAPI(mux, "/api/upload", s.handleUploadServiceMode)
	} else {
		s.handleAPI(mux, "/api/upload", s.handleUpload)
	}

	s.handleAPI(mux, "/api/chart/data", s.handleChartData)
	s.handleAPI(mux, "/api/chart/fields", s.handleChartFields)
	s.handleAPI(mux, "/api/dashboards", s.handleDashboards)
	s.handleAPI(mux, "/api/dashboards/", s.handleDashboardByID)
	s.handleAPI(mux, "/api/visualize/protocol-hierarchy", s.handleProtocolHierarchy)
	s.handleAPI(mux, "/api/visualize/sankey", s.handleVisualizeSankey)
	s.handleAPI(mux, "/api/visualize/treemap", s.handleVisualizeTreemap)
	s.handleAPI(mux, "/api/visualize/bar3d", s.handleVisualizeBar3D)
	s.handleAPI(mux, "/api/visualize/graph", s.handleVisualizeGraph)
	s.handleAPI(mux, "/api/visualize/geo", s.handleVisualizeGeo)
	s.handleAPI(mux, "/api/visualize/geo-all", s.handleVisualizeGeoAll)
	s.handleAPI(mux, "/api/visualize/scatter3d", s.handleVisualizeScatter3D)
	s.handleAPI(mux, "/api/visualize/hosts-graph", s.handleVisualizeHostsGraph)
	s.handleAPI(mux, "/api/hosts", s.handleHosts)
	s.handleAPI(mux, "/api/hosts/download-pcap", s.handleHostDownloadPCAP)
	s.handleAPI(mux, "/api/hosts/top-talkers", s.handleHostsTopTalkers)
	s.handleAPI(mux, "/api/hosts/traffic-distribution", s.handleHostsTrafficDistribution)
	s.handleAPI(mux, "/api/hosts/applications", s.handleHostsApplications)
	s.handleAPI(mux, "/api/hosts/protocols", s.handleHostsProtocols)
	s.handleAPI(mux, "/api/devices", s.handleDevices)
	s.handleAPI(mux, "/api/devices/mac-vendors", s.handleDevicesMACVendors)
	s.handleAPI(mux, "/api/devices/hardware", s.handleDevicesHardware)
	s.handleAPI(mux, "/api/devices/operating-systems", s.handleDevicesOperatingSystems)
	s.handleAPI(mux, "/api/devices/applications", s.handleDevicesApplications)
	s.handleAPI(mux, "/api/devices/traffic-distribution", s.handleDevicesTrafficDistribution)
	s.handleAPI(mux, "/api/connections", s.handleConnections)
	s.handleAPI(mux, "/api/connections/conversation", s.handleConnectionConversation)
	s.handleAPI(mux, "/api/connections/network-conversation", s.handleNetworkConversation)
	s.handleAPI(mux, "/api/connections/download-pcap", s.handleConnectionDownloadPCAP)
	s.handleAPI(mux, "/api/flows/query", s.handleFlowQuery)
	s.handleAPI(mux, "/api/flows/exports/query", s.handleFlowExportQuery)
	s.handleAPI(mux, "/api/investigation/capture", s.handleCaptureEvidence)
	s.handleAPI(mux, "/api/investigation/reproduction", s.handleReproductionBundle)
	s.handleAPI(mux, "/api/analyst/capabilities", s.handleAnalystCapabilities)
	s.handleAPI(mux, "/api/analyst/binding", s.handleAnalystBinding)
	s.handleAPI(mux, "/api/analyst/catalogue", s.handleAnalystCatalogue)
	s.handleAPI(mux, "/api/analyst/occurrences", s.handleAnalystOccurrences)
	s.handleAPI(mux, "/api/analyst/resolve", s.handleAnalystOccurrence)
	s.handleAPI(mux, "/api/analyst/workspace", s.handleAnalystWorkspace)
	s.handleAPI(mux, "/api/analyst/log-review", s.handleAnalystLogReview)
	s.handleAPI(mux, "/api/analyst/inspect", s.handleAnalystInspect)
	s.handleAPI(mux, "/api/investigation/health", s.handleInvestigationHealth)
	s.handleAPI(mux, "/api/investigation/streams", s.handleStreamEvidence)
	s.handleAPI(mux, "/api/investigation/stream-content", s.handleStreamContent)
	s.handleAPI(mux, "/api/investigation/interpret-stream", s.handleInterpretStream)
	s.handleAPI(mux, "/api/investigation/tls-capture", s.handleTLSCapture)
	s.handleAPI(mux, "/api/investigation/packet-export", s.handlePacketExport)
	s.handleAPI(mux, "/api/connections/top-by-traffic", s.handleConnectionsTopByTraffic)
	s.handleAPI(mux, "/api/connections/protocols", s.handleConnectionsProtocols)
	s.handleAPI(mux, "/api/connections/applications", s.handleConnectionsApplications)
	s.handleAPI(mux, "/api/connections/duration", s.handleConnectionsDuration)
	s.handleAPI(mux, "/api/http", s.handleHTTP)
	s.handleAPI(mux, "/api/http/download-pcap", s.handleHTTPDownloadPCAP)
	s.handleAPI(mux, "/api/http/top-hosts", s.handleHTTPTopHosts)
	s.handleAPI(mux, "/api/http/status-codes", s.handleHTTPStatusCodes)
	s.handleAPI(mux, "/api/http/methods", s.handleHTTPMethods)
	s.handleAPI(mux, "/api/http/content-types", s.handleHTTPContentTypes)
	s.handleAPI(mux, "/api/certificates", s.handleCertificates)
	s.handleAPI(mux, "/api/certificates/download-pcap", s.handleCertificateDownloadPCAP)
	s.handleAPI(mux, "/api/certificates/top-issuers", s.handleCertificatesTopIssuers)
	s.handleAPI(mux, "/api/certificates/status-distribution", s.handleCertificatesStatusDistribution)
	s.handleAPI(mux, "/api/certificates/key-algorithms", s.handleCertificatesKeyAlgorithms)
	s.handleAPI(mux, "/api/certificates/expiration-timeline", s.handleCertificatesExpirationTimeline)
	s.handleAPI(mux, "/api/secrets", s.handleSecrets)
	s.handleAPI(mux, "/api/secrets/by-service", s.handleSecretsByService)
	s.handleAPI(mux, "/api/secrets/timeline", s.handleSecretsTimeline)
	s.handleAPI(mux, "/api/secrets/usernames", s.handleSecretsUsernames)
	s.handleAPI(mux, "/api/secrets/flows", s.handleSecretsFlows)
	s.handleAPI(mux, "/api/auth-activity", s.handleAuthActivity)

	s.handleAPI(mux, "/api/services", s.handleServices)
	s.handleAPI(mux, "/api/services/top-by-traffic", s.handleServicesTopByTraffic)
	s.handleAPI(mux, "/api/services/protocols", s.handleServicesProtocols)
	s.handleAPI(mux, "/api/services/top-ports", s.handleServicesTopPorts)
	s.handleAPI(mux, "/api/services/top-products", s.handleServicesTopProducts)
	s.handleAPI(mux, "/api/domains", s.handleDomains)
	s.handleAPI(mux, "/api/domains/top-by-queries", s.handleDomainsTopByQueries)
	s.handleAPI(mux, "/api/domains/tlds", s.handleDomainsTLDs)
	s.handleAPI(mux, "/api/domains/record-types", s.handleDomainsRecordTypes)
	s.handleAPI(mux, "/api/domains/subdomain-distribution", s.handleDomainsSubdomainDistribution)
	s.handleAPI(mux, "/api/fingerprints", s.handleFingerprints)
	s.handleAPI(mux, "/api/fingerprints/type-distribution", s.handleFingerprintsTypeDistribution)
	s.handleAPI(mux, "/api/fingerprints/top-ja4", s.handleFingerprintsTopJA4)
	s.handleAPI(mux, "/api/fingerprints/top-ja4ssh", s.handleFingerprintsTopJA4SSH)
	s.handleAPI(mux, "/api/fingerprints/hosts-per-fingerprint", s.handleFingerprintsHostsPerFingerprint)
	s.handleAPI(mux, "/api/software", s.handleSoftware)
	s.handleAPI(mux, "/api/software/top-products", s.handleSoftwareTopProducts)
	s.handleAPI(mux, "/api/software/vendors", s.handleSoftwareVendors)
	s.handleAPI(mux, "/api/software/operating-systems", s.handleSoftwareOperatingSystems)
	s.handleAPI(mux, "/api/software/versions", s.handleSoftwareVersions)
	s.handleAPI(mux, "/api/vulnerabilities", s.handleVulnerabilities)
	s.handleAPI(mux, "/api/vulnerabilities/severity", s.handleVulnerabilitiesSeverity)
	s.handleAPI(mux, "/api/vulnerabilities/top-vulnerable-software", s.handleVulnerabilitiesTopVulnerableSoftware)
	s.handleAPI(mux, "/api/vulnerabilities/access-vectors", s.handleVulnerabilitiesAccessVectors)
	s.handleAPI(mux, "/api/vulnerabilities/exploit-types", s.handleVulnerabilitiesExploitTypes)
	s.handleAPI(mux, "/api/vulnerabilities/top-affected-hosts", s.handleVulnerabilitiesTopAffectedHosts)
	s.handleAPI(mux, "/api/vulnerabilities/exploit-file", s.handleExploitFileContent)
	s.handleAPI(mux, "/api/report-issue", s.handleReportIssue)
	s.handleAPI(mux, "/api/progress/", s.handleProgress)

	s.handleAPI(mux, "/api/try/session/", s.handleSessionSelect)
	// Service-specific endpoints (only registered in service mode)
	if s.isServiceMode {
		s.handleAPI(mux, "/api/quota", s.handleQuota)
		s.handleAPI(mux, "/api/try/sessions", s.handleListSessions)
		s.handleAPI(mux, "/api/status/", s.handleStatus) // Session-specific status for polling
		mux.HandleFunc("/view/", s.handleViewSession)
		mux.HandleFunc("/health", s.handleHealth)
	}

	// Mount MCP endpoint (admin-token protected). The MCP server is mounted
	// in both local and service mode so operators can opt into it on a
	// trusted host without enabling the rest of service mode. When the
	// NETCAP_MCP_ADMIN_TOKEN env var is unset, this is a no-op.
	s.mountMCP(mux, "http://"+s.addr)

	// robots.txt — served explicitly, before the SPA catch-all below.
	//
	// Without this route the catch-all answers /robots.txt with index.html.
	// Crawlers treat an HTML response as "no robots.txt at all", so the file is
	// registered here regardless of what it says.
	//
	// What it says is a product decision: the hosted demo at try.netcap.io is
	// meant to be discoverable, so this allows crawling. The API and the data
	// endpoints are disallowed — they are per-session analysis results, not
	// content, and nothing links to them.
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("User-agent: *\nAllow: /\nDisallow: /api/\nDisallow: /mcp\n"))
	})

	// Static files - frontend SPA with fallback to index.html for client-side routing
	mux.Handle("/", s.handleStatic())
}

// middleware wraps the registered routes with the checks every request passes.
func (s *Server) middleware(mux *http.ServeMux) http.Handler {
	return s.localSecurityMiddleware(gzipMiddleware(s.corsMiddleware(retryAfterMiddleware(s.serviceWriteGate(mux, s.captureSelectionMiddleware(mux))))))
}

// serve starts the HTTP server and its background workers.
func (s *Server) serve(listener net.Listener, mux *http.ServeMux) {
	s.httpServer = &http.Server{
		Addr:         s.addr,
		Handler:      s.middleware(mux),
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 5 * time.Minute,
		IdleTimeout:  120 * time.Second,
	}

	// Start background workers for service mode and local mode
	if s.jobQueue != nil {
		// Start job processor
		s.wg.Add(1)
		go s.processJobs(s.runAnalysis)
		if s.isServiceMode {
			log.Println("[WebUI] Started job processor for service mode")
		} else {
			log.Println("[WebUI] Started job processor for local mode")
		}

		// Start cleanup routine (service mode only)
		if s.isServiceMode {
			s.wg.Add(1)
			go s.cleanupRoutine()
			log.Println("[WebUI] Started cleanup routine for service mode")
		}
	}

	// Start HTTP server first
	go func() {
		log.Printf("Web UI server starting on http://%s\n", s.addr)
		if err := s.httpServer.Serve(listener); err != nil && err != http.ErrServerClosed {
			log.Printf("Web UI server error: %v\n", err)
		}
	}()

	// Load and queue preloaded pcaps after server starts (in goroutine to avoid blocking)
	// This can take time with many files and the channel may block if queue is full
	if s.isServiceMode && s.jobQueue != nil {
		s.startProcessingWork(s.loadPreloadedPcaps)
	}
}

// handleDecodersRouter routes decoder-related requests to the appropriate handler
func (s *Server) handleDecodersRouter(w http.ResponseWriter, r *http.Request) {
	log.Printf("[WebUI] Decoders router: path=%s", r.URL.Path)

	// Check if this is a request for all decoder fields
	if r.URL.Path == "/api/decoders/fields" {
		s.handleAllDecoderFields(w, r)
		return
	}

	// Check if this is a request for specific decoder fields
	if strings.HasSuffix(r.URL.Path, "/fields") && r.URL.Path != "/api/decoders/config" {
		s.handleDecoderFields(w, r)
		return
	}

	// Check if this is a request for decoder config
	if r.URL.Path == "/api/decoders/config" {
		s.handleDecoderConfig(w, r)
		return
	}

	// Otherwise, it's a list decoders request
	s.handleDecoders(w, r)
}

// Stop gracefully stops the HTTP server
func (s *Server) Stop(ctx context.Context) error {
	log.Println("[WebUI] Shutting down server...")
	s.stopProcessingAdmission()
	s.mu.RLock()
	cleanupMCP := s.mcpCleanup
	s.mu.RUnlock()
	if cleanupMCP != nil {
		cleanupMCP()
	}
	s.mu.RLock()
	if s.ownedLive != nil && s.ownedLive.Cancel != nil {
		s.ownedLive.Cancel()
	}
	s.mu.RUnlock()

	s.currentCmdMutex.Lock()
	for lane, process := range s.captureProcesses {
		if process != nil {
			if err := process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
				log.Printf("[WebUI] Error killing capture process %d: %v", process.Pid, err)
			}
			s.captureProcesses[lane] = nil
		}
	}
	s.currentCmdMutex.Unlock()

	// Stop HTTP server
	if s.httpServer != nil {
		if err := s.httpServer.Shutdown(ctx); err != nil {
			log.Printf("[WebUI] Error shutting down HTTP server: %v", err)
		}
	}

	// Wait for background workers to finish
	if s.isServiceMode || s.jobQueue != nil {
		// Wait with timeout
		done := make(chan struct{})
		go func() {
			s.wg.Wait()
			close(done)
		}()

		select {
		case <-done:
			log.Println("[WebUI] All background workers stopped")
		case <-ctx.Done():
			log.Println("[WebUI] Shutdown timeout, forcing exit")
		}
	}

	log.Println("[WebUI] Shutdown complete")
	return nil
}

// SetProcessingStarted marks an externally managed CLI capture as active.
func (s *Server) SetProcessingStarted() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.isProcessing = true
}

// SetProcessingComplete finishes the external capture without hiding queued work.
func (s *Server) SetProcessingComplete() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.isProcessing = false
}

// IsProcessing includes admitted capture, queued analysis, and post-processing work.
func (s *Server) IsProcessing() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.processingLocked()
}

// UpdateOutputDir updates the output directory (useful for multi-file processing)
func (s *Server) UpdateOutputDir(outDir string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.outDir = outDir
	log.Printf("[WebUI] Output directory updated: outDir=%s (baseOutDir=%s remains unchanged)", outDir, s.baseOutDir)
}

// AddInputFile adds a new input file to be processed (for "Open With" functionality on macOS)
// This creates a session and queues a job for the file
func (s *Server) AddInputFile(filePath string) {
	s.mu.Lock()
	// Check if file already exists in the list
	if slices.Contains(s.inputFiles, filePath) {
		log.Printf("[WebUI] Input file already exists: %s", filePath)
		s.mu.Unlock()
		return
	}
	s.inputFiles = append(s.inputFiles, filePath)
	s.mu.Unlock()

	log.Printf("[WebUI] Added input file: %s", filePath)

	// Get file info
	fileInfo, err := os.Stat(filePath)
	if err != nil {
		log.Printf("[WebUI] Failed to stat input file %s: %v", filePath, err)
		return
	}

	// Check if job queue is available
	if s.jobQueue == nil {
		log.Printf("[WebUI] Job queue not available, cannot process file: %s", filePath)
		return
	}

	// Generate session ID for this file
	sessionID := generateSessionID()

	// Create results directory
	var resultsDir string
	if s.isServiceMode && s.serviceConfig != nil {
		resultsDir = filepath.Join(s.serviceConfig.DataDir, "results", sessionID)
	} else {
		resultsDir = filepath.Join(s.baseOutDir, sessionID)
	}

	if err := os.MkdirAll(resultsDir, 0755); err != nil {
		log.Printf("[WebUI] Failed to create results directory for %s: %v", filePath, err)
		return
	}

	// Load BPF filter from saved configuration
	bpfConfig := s.loadBPFConfig()

	// Create session info (only needed if session manager is available)
	if s.sessionManager != nil {
		filename := filepath.Base(filePath)
		shareURL := fmt.Sprintf("/view/%s", sessionID)
		session := &SessionInfo{
			SessionID:       sessionID,
			IP:              "desktop", // Special IP for desktop app opened files
			UploadTimestamp: time.Now(),
			InputFile:       filePath,
			InputFilename:   filename,
			InputFileSize:   fileInfo.Size(),
			OutputDir:       resultsDir,
			Status:          StatusQueued,
			ResultsReady:    false,
			ShareUrl:        shareURL,
			IsPreloaded:     false,
			BPFFilter:       bpfConfig.Filter,
			IncludeDecoders: "",
			ExcludeDecoders: "",
		}

		// Add session to manager
		s.sessionManager.AddSession(session)

		// Save session metadata to disk
		if err := s.sessionManager.SaveSessionMetadata(sessionID); err != nil {
			log.Printf("[WebUI] Warning: Failed to save session metadata for %s: %v", sessionID, err)
		}
	}

	// Queue analysis job
	job := &AnalysisJob{
		SessionID:       sessionID,
		InputFile:       filePath,
		OutputDir:       resultsDir,
		EnableDPI:       s.configuredDPI(),
		BPFFilter:       bpfConfig.Filter,
		IncludeDecoders: "",
		ExcludeDecoders: "",
	}

	if err := s.enqueueAnalysis(job, true); err != nil {
		s.recordAnalysisFailure(job, err.Error(), "")
		return
	}

	log.Printf("[WebUI] Queued job for input file: %s (session: %s)", filePath, sessionID)
}

// GetOutputDir returns the current output directory
func (s *Server) GetOutputDir() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.outDir
}

// SetFileOutputDir stores the actual output directory for a specific input file
// and updates the active output directory to point to this location
func (s *Server) SetFileOutputDir(inputFile, outputDir string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fileOutputDirs[inputFile] = outputDir
	if s.activeInputFile == "" || s.activeInputFile == inputFile {
		s.outDir = outputDir
	}
	log.Printf("[WebUI] Output directory set for %s: %s", inputFile, outputDir)
}

// GetFileOutputDir retrieves the output directory for a specific input file
func (s *Server) GetFileOutputDir(inputFile string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	dir, exists := s.fileOutputDirs[inputFile]
	return dir, exists
}

// MarkFileCompleted marks a specific input file as completed
func (s *Server) MarkFileCompleted(inputFile string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.completedFiles[inputFile] = true
	if err := s.saveLocalChildStateLocked(inputFile); err != nil {
		delete(s.completedFiles, inputFile)
		s.fileErrors[inputFile] = FileError{InputFile: inputFile, Error: "Failed to persist child completion: " + err.Error(), Timestamp: time.Now().Unix()}
	}
	log.Printf("[WebUI] File marked as completed: %s", inputFile)
}

// SetFileBPFFilter stores the BPF filter used for a specific input file
func (s *Server) SetFileBPFFilter(inputFile, bpfFilter string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fileBPFFilters[inputFile] = bpfFilter
	if bpfFilter != "" {
		log.Printf("[WebUI] BPF filter set for %s: %s", inputFile, bpfFilter)
	}
}

// setFileCoverage records why a completed local analysis is partial.
func (s *Server) setFileCoverage(inputFile, coverage string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if coverage == "" {
		delete(s.fileCoverage, inputFile)
		return
	}
	if s.fileCoverage == nil {
		s.fileCoverage = make(map[string]string)
	}
	s.fileCoverage[inputFile] = coverage
}

// SetFileProcessingTime stores the processing time for a specific input file
func (s *Server) SetFileProcessingTime(inputFile string, durationSeconds float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fileProcessingTime[inputFile] = durationSeconds
	if err := s.saveLocalChildStateLocked(inputFile); err != nil {
		log.Printf("[WebUI] Child timing persistence failed: %v", err)
	}
	log.Printf("[WebUI] Processing time set for %s: %.2f seconds", inputFile, durationSeconds)
}

// GetFileProcessingTime retrieves the processing time for a specific input file
func (s *Server) GetFileProcessingTime(inputFile string) (float64, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	time, exists := s.fileProcessingTime[inputFile]
	return time, exists
}

// IsFileCompleted checks if a file has completed processing
func (s *Server) IsFileCompleted(inputFile string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.completedFiles[inputFile]
}

// GetCompletedFiles returns a copy of the completed files map
func (s *Server) GetCompletedFiles() map[string]bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	completed := make(map[string]bool)
	maps.Copy(completed, s.completedFiles)
	return completed
}

// UpdateProcessingStats updates the live processing statistics
func (s *Server) UpdateProcessingStats(stats ProcessingStats) {
	s.mu.Lock()
	defer s.mu.Unlock()
	stats.LastUpdate = time.Now().Unix()
	s.processingStats = stats
}

// SetFileError records an error for a specific file
func (s *Server) SetFileError(inputFile, errorMsg, errorLogPath string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fileErrors[inputFile] = FileError{
		InputFile:    inputFile,
		Error:        errorMsg,
		ErrorLogPath: errorLogPath,
		Timestamp:    time.Now().Unix(),
	}
	if err := s.saveLocalChildStateLocked(inputFile); err != nil {
		log.Printf("[WebUI] Child failure persistence failed: %v", err)
	}
	log.Printf("[WebUI] Error recorded for file %s: %s", inputFile, errorMsg)
	if errorLogPath != "" {
		log.Printf("[WebUI] Error log saved to: %s", errorLogPath)
	}
}

// GetFileError returns the error for a specific file, if any
func (s *Server) GetFileError(inputFile string) (FileError, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	err, exists := s.fileErrors[inputFile]
	return err, exists
}

// requestLogging turns per-request logging on or off.
//
// A plain `return false` at the top of shouldLogRequest left the rest of the
// function unreachable, which `go vet` reports. Gating on a constant keeps the
// filtering logic compiled and vet-clean, so flipping this back on is a
// one-word change that cannot have bit-rotted in the meantime.
const requestLogging = false

// shouldLogRequest returns true if the request should be logged
func shouldLogRequest(path string) bool {
	if !requestLogging {
		return false
	}

	// Skip logging for static assets
	if strings.HasPrefix(path, "/assets/") ||
		strings.HasPrefix(path, "/static/") ||
		path == "/favicon.ico" ||
		strings.HasSuffix(path, ".js") ||
		strings.HasSuffix(path, ".css") ||
		strings.HasSuffix(path, ".map") ||
		strings.HasSuffix(path, ".png") ||
		strings.HasSuffix(path, ".jpg") ||
		strings.HasSuffix(path, ".jpeg") ||
		strings.HasSuffix(path, ".gif") ||
		strings.HasSuffix(path, ".svg") ||
		strings.HasSuffix(path, ".ico") ||
		strings.HasSuffix(path, ".woff") ||
		strings.HasSuffix(path, ".woff2") ||
		strings.HasSuffix(path, ".ttf") ||
		strings.HasSuffix(path, ".eot") {
		return false
	}
	return true
}

// corsAllowedOrigins lists origins permitted to read the API cross-origin in
// service mode, from NC_CORS_ALLOWED_ORIGINS (comma-separated). Empty means
// same-origin only, which is what a normal deployment needs.
func corsAllowedOrigins() map[string]bool {
	raw := os.Getenv("NC_CORS_ALLOWED_ORIGINS")
	if raw == "" {
		return nil
	}

	allowed := make(map[string]bool)

	for _, o := range strings.Split(raw, ",") {
		if o = strings.TrimSpace(o); o != "" {
			allowed[o] = true
		}
	}

	return allowed
}

// Cross-origin access requires an explicit origin, in either mode.
func (s *Server) corsMiddleware(next http.Handler) http.Handler {
	s.mu.RLock()
	isServiceMode := s.isServiceMode
	s.mu.RUnlock()

	allowed := corsAllowedOrigins()

	if isServiceMode && len(allowed) > 0 {
		log.Printf("[WebUI] CORS: allowing %d configured origin(s)", len(allowed))
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Log incoming request (skip static assets)
		if shouldLogRequest(r.URL.Path) {
			log.Printf("[WebUI] %s %s", r.Method, r.URL.Path)
		}

		switch {
		case allowed[r.Header.Get("Origin")]:
			// Echo the specific origin rather than "*", and vary on it so a
			// cache cannot serve one origin's response to another.
			w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
			w.Header().Add("Vary", "Origin")

		default:
			// No CORS headers: same-origin requests are unaffected, and a
			// cross-origin reader cannot see the response.
			w.Header().Add("Vary", "Origin")
		}

		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// gzipResponseWriter wraps http.ResponseWriter to compress responses with gzip
type gzipResponseWriter struct {
	stdio.Writer
	http.ResponseWriter
	wroteHeader bool
}

func (w *gzipResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *gzipResponseWriter) WriteHeader(status int) {
	w.wroteHeader = true
	w.ResponseWriter.WriteHeader(status)
}

func (w *gzipResponseWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.Writer.Write(b)
}

// gzipMiddleware compresses HTTP responses with gzip when supported by client
func gzipMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Check if client accepts gzip encoding
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			next.ServeHTTP(w, r)
			return
		}

		// Skip compression for SSE streams
		if strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
			next.ServeHTTP(w, r)
			return
		}

		// Skip compression for file download endpoints
		// These handle Content-Length and streaming themselves
		path := r.URL.Path
		if strings.HasPrefix(path, "/api/files/input/download/") ||
			strings.HasPrefix(path, "/api/extracted-files/download") ||
			strings.HasPrefix(path, "/api/connections/download-pcap") ||
			strings.HasPrefix(path, "/api/hosts/download-pcap") ||
			strings.HasPrefix(path, "/api/http/download-pcap") ||
			strings.HasPrefix(path, "/api/certificates/download-pcap") ||
			strings.HasPrefix(path, "/api/chart/data") {
			next.ServeHTTP(w, r)
			return
		}

		// Don't compress certain file types that are already compressed
		if strings.HasSuffix(path, ".png") ||
			strings.HasSuffix(path, ".jpg") ||
			strings.HasSuffix(path, ".jpeg") ||
			strings.HasSuffix(path, ".gif") ||
			strings.HasSuffix(path, ".webp") ||
			strings.HasSuffix(path, ".woff") ||
			strings.HasSuffix(path, ".woff2") ||
			strings.HasSuffix(path, ".gz") ||
			strings.HasSuffix(path, ".zip") ||
			strings.HasSuffix(path, ".br") ||
			strings.HasSuffix(path, ".pcap") ||
			strings.HasSuffix(path, ".pcapng") {
			next.ServeHTTP(w, r)
			return
		}

		// Set headers for gzip compression
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Add("Vary", "Accept-Encoding")

		// Create gzip writer
		gz := gzip.NewWriter(w)
		defer gz.Close()

		// Wrap response writer
		gzw := &gzipResponseWriter{
			Writer:         gz,
			ResponseWriter: w,
		}

		next.ServeHTTP(gzw, r)
	})
}

// GetURL returns the full URL of the web UI
func (s *Server) GetURL() string {
	return fmt.Sprintf("http://%s", s.addr)
}

// SetDebugLogging sets the debug logging state
func (s *Server) SetDebugLogging(enabled bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.debugLogging = enabled
}

// GetDebugLogging returns the current debug logging state
func (s *Server) GetDebugLogging() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.debugLogging
}

// SetPayloadCapture sets the payload capture state for future analysis
func (s *Server) SetPayloadCapture(enabled bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.payloadCapture = enabled
}

// GetPayloadCapture returns the current payload capture state
func (s *Server) GetPayloadCapture() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.payloadCapture
}

// SetCollector sets the collector reference for runtime configuration changes
func (s *Server) SetCollector(collector CollectorInterface) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.collector = collector
}

// SetLiveMode sets whether the server is in live capture mode
func (s *Server) SetLiveMode(isLive bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.isLiveMode = isLive
}

// IsLiveMode returns whether the server is in live capture mode
func (s *Server) IsLiveMode() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.isLiveMode
}

// SetStopCapture sets the cancel function for stopping live capture
func (s *Server) SetStopCapture(cancel context.CancelFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopCapture = cancel
}

// SetUploadCallback sets the callback function for file uploads
func (s *Server) SetUploadCallback(callback UploadCallbackFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.uploadCallback = callback
}

// GetUserIP extracts the user's IP address from the request
func (s *Server) getUserIP(r *http.Request) string {
	// Check X-Forwarded-For header first (for proxies)
	if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
		// Take the first IP if there are multiple
		ips := strings.Split(forwarded, ",")
		if len(ips) > 0 {
			return addressGroup(strings.TrimSpace(ips[0]))
		}
	}

	// Check X-Real-IP header
	if realIP := r.Header.Get("X-Real-IP"); realIP != "" {
		return addressGroup(realIP)
	}

	// Fall back to RemoteAddr
	ip := r.RemoteAddr
	// Remove port if present
	if idx := strings.LastIndex(ip, ":"); idx != -1 {
		ip = ip[:idx]
	}
	return addressGroup(ip)
}

// addressGroup returns the /64 network of an IPv6 address: one client can use
// every address in it, so limits apply to the network.
func addressGroup(ip string) string {
	addr, err := netip.ParseAddr(strings.Trim(ip, "[]"))
	if err != nil || addr.Unmap().Is4() || addr.IsLoopback() {
		return ip
	}
	prefix, err := addr.WithZone("").Prefix(64)
	if err != nil {
		return ip
	}
	return prefix.String()
}

// GetDPIPreferences retrieves DPI preferences for a user
func (s *Server) GetDPIPreferences(userIP string) *UserDPIPreferences {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if prefs, exists := s.dpiPreferences[userIP]; exists {
		return prefs
	}
	return nil
}

// SetDPIPreferences sets DPI preferences for a user
func (s *Server) SetDPIPreferences(userIP string, prefs *UserDPIPreferences) {
	s.mu.Lock()
	defer s.mu.Unlock()

	prefs.LastUpdated = time.Now()
	s.dpiPreferences[userIP] = prefs

	log.Printf("[WebUI] Updated DPI preferences for %s: %v", userIP, prefs.EnabledModules)
}

// processJobs runs one capture at a time and hands completed captures to the post-processing workers.
func (s *Server) processJobs(runAnalysis func(*AnalysisJob)) {
	defer s.wg.Done()
	postQueue := make(chan *AnalysisJob, 1)
	defer close(postQueue)
	for range 2 {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			for job := range postQueue {
				s.runPostCapture(job)
			}
		}()
	}

	dispatch := captureDispatch{depth: &s.captureDispatchDepth}
	run := func(job *AnalysisJob) {
		s.mu.RLock()
		stopping := s.processingStopping
		s.mu.RUnlock()
		if stopping {
			s.recordAnalysisFailure(job, "Analysis canceled during shutdown", "")
			job.processingDone()
			return
		}
		// Set current processing job
		s.currentJobMutex.Lock()
		active := &s.currentProcessing
		if job.captureLane == captureAuxiliary {
			active = &s.auxiliaryProcessing
		}
		*active = job
		s.currentJobMutex.Unlock()

		// Increment processed counter and calculate position
		currentPos := atomic.AddInt64(&s.jobsProcessed, 1)
		totalScheduled := atomic.LoadInt64(&s.jobsScheduled)

		log.Printf("[WebUI] Job received from queue: processing job %d/%d, session=%s, file=%s",
			currentPos, totalScheduled, job.SessionID, job.InputFile)

		// Wrap job processing with panic recovery to prevent crashes from killing the service
		func() {
			transferred := false
			defer func() {
				s.currentJobMutex.Lock()
				*active = nil
				s.currentJobMutex.Unlock()
				if !transferred {
					job.processingDone()
				}
			}()
			defer func() {
				if r := recover(); r != nil {
					log.Printf("[WebUI] PANIC recovered in job processor for session %s: %v", job.SessionID, r)
					log.Printf("[WebUI] Stack trace:\n%s", debug.Stack())

					// Mark session as failed
					s.recordAnalysisFailure(job, fmt.Sprintf("Analysis crashed: %v", r), "")
				}
			}()

			job.deferCompletion = true
			runAnalysis(job)
			if job.postCapture != nil {
				select {
				case postQueue <- job:
					transferred = true
				case <-s.shutdownChan:
					s.recordAnalysisFailure(job, "Analysis canceled during shutdown", "")
				}
			}
		}()

		log.Printf("[WebUI] Job processing completed: job %d/%d, session=%s", currentPos, totalScheduled, job.SessionID)
	}
	if auxiliaryCaptureEnabled() {
		s.dispatchWithAuxiliary(&dispatch, run)
		return
	}
	defer s.cancelPendingCaptures(&dispatch)
	for job := dispatch.next(s.jobQueue, s.shutdownChan); job != nil; job = dispatch.next(s.jobQueue, s.shutdownChan) {
		run(job)
	}
}

// getExcludeDecoders returns the list of decoders to exclude for this job.
// The list is filtered against the decoders actually registered in this build:
// the collector rejects an exclude naming a decoder it does not have
// (ErrInvalidDecoder), and the App Store build compiles several decoders out
// via nodpi/noyara/nomagika. Filtering here keeps the in-process path working
// regardless of which decoders a given build carries.
func getExcludeDecoders(job *AnalysisJob) string {
	excludeDecoders := job.ExcludeDecoders
	if required := inProcessRequiredExcludes(); required != "" {
		if excludeDecoders != "" {
			excludeDecoders += "," + required
		} else {
			excludeDecoders = required
		}
	}

	return filterRegisteredDecoders(excludeDecoders)
}

// filterRegisteredDecoders drops any comma-separated decoder name that is not
// present in the runtime decoder registry, so an exclude list never names a
// decoder this build lacks. Order and duplicates of the surviving names are
// preserved. An empty input returns an empty string.
func filterRegisteredDecoders(csv string) string {
	if csv == "" {
		return ""
	}
	kept := make([]string, 0)
	for _, name := range strings.Split(csv, ",") {
		if name == "" {
			continue
		}
		if _, ok := decoderutils.AllDecoderNames[name]; ok {
			kept = append(kept, name)
		}
	}
	return strings.Join(kept, ",")
}

// executeRulesForJob executes all enabled rules for a completed analysis job
func (s *Server) executeRulesForJob(job *AnalysisJob) (resultErr error) {
	mode := "[Service]"
	if !s.isServiceMode {
		mode = "[WebUI]"
	}
	log.Printf("%s Starting rule execution for session %s", mode, job.SessionID)

	// Load rules config
	var config *rules.Config
	var err error
	if job.settings != nil {
		config = job.settings.Rules
	}
	if config == nil {
		config, err = s.loadRulesConfig()
	}
	if err != nil {
		log.Printf("%s Failed to load rules config for session %s: %v", mode, job.SessionID, err)
		return err
	}

	// Filter for enabled rules only
	enabledRules := make([]*rules.Rule, 0)
	for _, rule := range config.Rules {
		if rule.Enabled {
			enabledRules = append(enabledRules, rule)
		}
	}
	source := "local"
	if s.isServiceMode {
		source = "embedded"
		if os.Getenv("NC_SERVICE_RULES_MODE") == "operator" {
			source = "operator"
		}
	}
	if err := writeAnalysisJSON(job.OutputDir, rulePackProvenanceFile, rulePackProvenance{ruleDigest(config), source, len(enabledRules)}); err != nil {
		return fmt.Errorf("persist rule pack provenance: %w", err)
	}

	if len(enabledRules) == 0 {
		log.Printf("%s No enabled rules found for session %s, skipping rule execution", mode, job.SessionID)
		return nil
	}

	log.Printf("%s Executing %d enabled rules for session %s", mode, len(enabledRules), job.SessionID)
	release, available := leaseOfflineMutation(job.OutputDir)
	if !available {
		return fmt.Errorf("capture output is busy")
	}
	defer release()
	derivedStage, err := evidence.BeginDerivedStage(job.OutputDir, "Alert")
	if err != nil {
		return err
	}

	// Execute all enabled rules
	startTime := time.Now()

	// Share one incremental alert writer across the job's rule engines.
	alertWriter, err := s.openRuleAlertWriter(job.OutputDir, nil)
	if err != nil {
		log.Printf("%s Failed to create alert writer for session %s: %v", mode, job.SessionID, err)
		return err
	}
	defer func() {
		if err := alertWriter.Close(); err != nil {
			log.Printf("%s Failed to close alert writer for session %s: %v", mode, job.SessionID, err)
			if resultErr == nil {
				resultErr = err
			}
		}
		if resultErr == nil {
			resultErr = finishRuleAlertStage(job.OutputDir, derivedStage, s.shutdownChan)
		}
	}()

	stop, cancel := s.stopAfter(job.timeLimit)
	defer cancel()
	totalAlerts, err := ReplayCaptureRules(job.OutputDir, config, stop, alertWriter)
	if errors.Is(err, errAnalysisStopping) && !ruleReplayCanceled(s.shutdownChan, nil) {
		err = fmt.Errorf("exceeded the %s time limit", job.timeLimit)
	}
	log.Printf("%s Rule execution completed for session %s: %d rules, %d alerts (took %v)",
		mode, job.SessionID, len(enabledRules), totalAlerts, time.Since(startTime))
	return err
}

// runAnalysisInProcess executes a netcap capture analysis in-process
// TODO: nDPI or libprotoident seem to be leaking memory, causing virtual memory usage to grow unbounded.
// Needs more debugging.
func (s *Server) runAnalysisInProcess(job *AnalysisJob) {
	log.Printf("[WebUI] Starting in-process analysis for session %s", job.SessionID)
	s.inProcessCapture.Lock()
	defer s.inProcessCapture.Unlock()

	// Add panic recovery as defense in depth
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[WebUI] PANIC recovered in runAnalysisInProcess for session %s: %v", job.SessionID, r)
			log.Printf("[WebUI] Stack trace:\n%s", debug.Stack())

			errorMsg := fmt.Sprintf("Analysis crashed during execution: %v", r)
			if s.sessionManager != nil {
				s.sessionManager.UpdateSessionStatus(job.SessionID, StatusFailed, errorMsg, "")
			} else {
				s.SetFileError(job.InputFile, errorMsg, "")
			}
		}
	}()

	// Update status to processing
	if s.sessionManager != nil {
		s.sessionManager.UpdateSessionStatus(job.SessionID, StatusProcessing, "", "")
	}

	// Report memory usage before analysis
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	numGoroutines := runtime.NumGoroutine()
	log.Printf("[WebUI] Memory before analysis (session %s): Heap Alloc=%s, Heap Sys=%s, Goroutines=%d",
		job.SessionID, humanize.Bytes(m.HeapAlloc), humanize.Bytes(m.HeapSys), numGoroutines)

	startTime := time.Now()

	// Enable file extraction - create files directory within the output directory
	// Note: FileStorage must be a RELATIVE path since it gets joined with Out directory in SaveFile()
	fileStorageRelPath := "files"
	filesDir := filepath.Join(job.OutputDir, fileStorageRelPath)
	if err := os.MkdirAll(filesDir, 0755); err != nil {
		log.Printf("[WebUI] Warning: Failed to create files directory: %v", err)
		fileStorageRelPath = "" // Disable file storage if we can't create the directory
	} else {
		log.Printf("[WebUI] File extraction enabled for session %s: %s", job.SessionID, filesDir)
	}

	settings, settingsErr := s.settingsForJob(job)
	if settingsErr != nil {
		s.recordAnalysisFailure(job, settingsErr.Error(), "")
		return
	}
	defer settings.cleanup()
	runtimeSnapshot := settings.Runtime
	flowExports, flowPorts := runtimeSnapshot.FlowExports, runtimeSnapshot.FlowExportPorts
	captureEvidence, retainPackets := runtimeSnapshot.CaptureEvidence, runtimeSnapshot.RetainPackets
	segmentBytes, retentionBytes := runtimeSnapshot.PacketSegmentBytes, runtimeSnapshot.PacketRetentionBytes
	maintenanceInterval, flushInterval := runtimeSnapshot.LiveMaintenanceInterval, runtimeSnapshot.LiveFlushInterval
	maxRetainedTCPBytes, maxRetainedReassemblyBytes := runtimeSnapshot.MaxRetainedTCPBytes, runtimeSnapshot.MaxRetainedReassemblyBytes
	incrementalHTTP, captureTimeIdleExpiry := runtimeSnapshot.IncrementalHTTP, runtimeSnapshot.CaptureTimeIdleExpiry
	maxRetainedTCPStateBytes, maxAggregateStateBytes := runtimeSnapshot.MaxRetainedTCPStateBytes, runtimeSnapshot.MaxAggregateStateBytes
	if job.requireCaptureEvidence {
		captureEvidence = true
	}
	// Build collector configuration
	protoSettings := settings.Protobuf
	effectiveJob := *job
	effectiveJob.IncludeDecoders = settings.IncludeDecoders
	effectiveJob.ExcludeDecoders = settings.ExcludeDecoders
	c := collector.New(collector.Config{
		ReleaseCaches:           true,
		NetworkDetection:        settings.NetworkDetection,
		DNSResolutionContext:    settings.DNSContext,
		NetworkDetectionConfig:  os.Getenv("NC_NETWORK_DETECTION_CONFIG"),
		Workers:                 defaults.CaptureWorkers(),
		PacketBufferSize:        defaults.PacketBuffer,
		LiveMaintenanceInterval: maintenanceInterval,
		LiveFlushInterval:       flushInterval,
		WriteUnknownPackets:     false,
		Promisc:                 true,
		SnapLen:                 defaults.SnapLen,
		BaseLayer:               utils.GetBaseLayer("ethernet"),
		DecodeOptions:           utils.GetDecodeOptions("default"),
		DPI:                     job.EnableDPI,
		DPIModules:              runtimeSnapshot.DPIModules,
		ReassembleConnections:   true,
		FlowExports:             flowExports,
		CaptureEvidence:         captureEvidence,
		RetainPackets:           retainPackets, PacketSegmentBytes: segmentBytes, PacketRetentionBytes: retentionBytes,
		FlowExportPorts:      flowPorts,
		FreeOSMem:            0,
		LogErrors:            false,
		NoPrompt:             true,
		HTTPShutdownEndpoint: false,
		NoSignalHandling:     true, // Disable signal handling in service mode
		Timeout:              1 * time.Second,
		Labels:               "",
		Scatter:              true,
		ScatterDuration:      5 * time.Minute,
		DecoderConfig: &config.Config{
			ProtoSearchPaths: protoSettings.Paths, ProtoMessageTypes: protoSettings.Mappings, ProtoShowAlternatives: protoSettings.Alternatives,
			// As liveReassemblyArgs: a payload budget degrades affected flows
			// unless incremental HTTP, which has no loss mode, is on.
			MaxRetainedTCPBytes:        maxRetainedTCPBytes,
			LocalRetainedPayloadLoss:   maxRetainedTCPBytes > 0 && !incrementalHTTP,
			MaxRetainedReassemblyBytes: maxRetainedReassemblyBytes,
			IncrementalHTTP:            incrementalHTTP,
			MaxRetainedTCPStateBytes:   maxRetainedTCPStateBytes,
			MaxAggregateStateBytes:     maxAggregateStateBytes,
			LinkProfilesPath:           runtimeSnapshot.LinkProfilesPath,
			CaptureTimeIdleExpiry:      captureTimeIdleExpiry,

			Quiet:            true,
			PrintProgress:    false,
			Buffer:           true,
			MemBufferSize:    defaults.BufferSize,
			Compression:      true,
			CSV:              false,
			UnixSocket:       false,
			Encode:           false,
			Label:            false,
			Null:             false,
			Elastic:          false,
			ElasticConfig:    netio.ElasticConfig{},
			BulkSizeGoPacket: 2000,
			BulkSizeCustom:   1000,
			IncludeDecoders:  settings.IncludeDecoders,
			ExcludeDecoders:  getExcludeDecoders(&effectiveJob),
			Out:              job.OutputDir,
			Proto:            true,
			JSON:             false,
			Chan:             false,
			Source:           job.InputFile,
			IncludePayloads:  settings.Payload,
			ExportMetrics:    false,
			AddContext:       true,
			FlushEvery:       defaults.FlushEvery,
			DefragIPv4:       defaults.DefragIPv4,
			Checksum:         defaults.Checksum,
			NoOptCheck:       defaults.NoOptCheck,
			IgnoreFSMerr:     true, // Ignore FSM errors for better reliability
			AllowMissingInit: true, // Allow streams without handshake
			ModbusRTUEndpoints: func() string {
				return runtimeSnapshot.ModbusRTUEndpoints
			}(),
			DNP3PointMap: func() string {
				return runtimeSnapshot.DNP3PointMap
			}(),
			Debug:           false,
			HexDump:         false,
			WriteIncomplete: true, // Write incomplete streams immediately
			MemProfile:      "",
			// NOTE: Use default timeout values - aggressive timeouts cause streams to close prematurely!
			// For offline pcap analysis, timeouts are based on packet timestamps, not wall time.
			// Default values (24 hours for timeouts) work correctly for both online and offline captures.
			FileStorage:                    fileStorageRelPath,
			CalculateEntropy:               false,
			SaveConns:                      true, // Enable saving raw conversation data to tcp/udp folders
			TCPDebug:                       false,
			UseRE2:                         false,
			BannerSize:                     256,
			StreamDecoderBufSize:           10,
			HarvesterBannerSize:            256,
			HarvesterPortFilter:            true,
			StopAfterHarvesterMatch:        false,
			StopAfterServiceProbeMatch:     false,
			StopAfterServiceCategoryMiss:   false,
			CustomRegex:                    "",
			StreamBufferSize:               10,
			NumStreamWorkers:               runtime.NumCPU(),
			MaxStreamBytes:                 10485760,
			MaxBufferedPagesPerConnection:  0,
			MaxBufferedPagesTotal:          0,
			IgnoreDecoderInitErrors:        false,
			DisableGenericVersionHarvester: false,
			RemoveClosedStreams:            false,
			CompressionBlockSize:           defaults.CompressionBlockSize,
			CompressionLevel:               defaults.CompressionLevel,
		},
		ResolverConfig: inProcessResolverConfig(),
	})

	defer c.Stop()
	if err := c.PrepareCapture(func() (func(), error) { return applyArtifactJobConfig(job) }); err != nil {
		s.recordAnalysisFailure(job, err.Error(), "")
		return
	}
	c.Bpf = settings.BPF
	c.InputFile = job.InputFile
	behaviorOptions, err := s.behaviorOptionsForJob(job)
	if err != nil {
		s.recordAnalysisFailure(job, fmt.Sprintf("behavioral baseline setup: %v", err), "")
		return
	}
	stopBehavior, err := behaviorcommand.StartOptions(behaviorOptions, c, job.OutputDir, "pcap", false)
	if err != nil {
		s.recordAnalysisFailure(job, fmt.Sprintf("behavioral monitoring setup: %v", err), "")
		return
	}
	defer stopBehavior()
	if behaviorOptions.Enabled {
		s.SetCollector(c)
	}

	// Create error log file for capturing errors
	errorLogPath := filepath.Join(job.OutputDir, analysisErrorLogName)
	errorLogFile, err := os.Create(errorLogPath)
	if err != nil {
		log.Printf("[WebUI] Failed to create error log file: %v", err)
		errorLogPath = ""
	}

	// Execute collection
	var analysisErr error
	defer func() {
		if errorLogFile != nil {
			errorLogFile.Sync() // Flush before closing
			errorLogFile.Close()
		}

		// Clean up error log if analysis succeeded
		if analysisErr == nil && errorLogPath != "" {
			os.Remove(errorLogPath)
		}
	}()

	// Check if input is pcap or pcapng
	isPcap, err := collector.IsPcap(job.InputFile)
	if err != nil {
		analysisErr = fmt.Errorf("failed to check file type: %w", err)
		log.Printf("[WebUI] Analysis failed for session %s: %v", job.SessionID, analysisErr)

		if errorLogFile != nil {
			fmt.Fprintf(errorLogFile, "\n========================================\n")
			fmt.Fprintf(errorLogFile, "=== File Type Check Error ===\n")
			fmt.Fprintf(errorLogFile, "========================================\n\n")
			fmt.Fprintf(errorLogFile, "Session ID: %s\n", job.SessionID)
			fmt.Fprintf(errorLogFile, "Input File: %s\n", job.InputFile)
			fmt.Fprintf(errorLogFile, "\n--- Error Details ---\n")
			fmt.Fprintf(errorLogFile, "%s\n", analysisErr.Error())
			fmt.Fprintf(errorLogFile, "\n========================================\n")
			errorLogFile.Sync()
		}

		if s.sessionManager != nil {
			s.sessionManager.UpdateSessionStatus(job.SessionID, StatusFailed, fmt.Sprintf("Analysis failed: %v", analysisErr), errorLogPath)
		} else {
			s.SetFileError(job.InputFile, fmt.Sprintf("Analysis failed: %v", analysisErr), errorLogPath)
		}
		return
	}

	// Execute collection based on file type
	if job.BPFFilter != "" {
		analysisErr = c.CollectBPF(job.InputFile, job.BPFFilter)
	} else if isPcap {
		analysisErr = c.CollectPcap(job.InputFile)
	} else {
		analysisErr = c.CollectPcapNG(job.InputFile)
	}
	if err := stopBehavior(); err != nil {
		analysisErr = fmt.Errorf("behavioral monitoring: %w", err)
	}
	if err := c.GetNetworkDetectionError(); err != nil {
		analysisErr = fmt.Errorf("network detection failed: %w (capture error: %v)", err, analysisErr)
	}
	if note, ok := acceptPartialCapture(analysisErr, job.OutputDir, startTime, func() string { return analysisErr.Error() }); ok {
		log.Printf("[WebUI] Analysis of %s produced partial coverage: %s", job.InputFile, note)
		job.coverage, analysisErr = note, nil
	}

	duration := time.Since(startTime)

	if analysisErr != nil {
		log.Printf("[WebUI] Analysis failed for session %s: %v (duration: %v)", job.SessionID, analysisErr, duration)

		if errorLogFile != nil {
			// Write detailed error information
			fmt.Fprintf(errorLogFile, "\n========================================\n")
			fmt.Fprintf(errorLogFile, "=== Analysis Error Summary ===\n")
			fmt.Fprintf(errorLogFile, "========================================\n\n")
			fmt.Fprintf(errorLogFile, "Session ID: %s\n", job.SessionID)
			fmt.Fprintf(errorLogFile, "Input File: %s\n", job.InputFile)
			fmt.Fprintf(errorLogFile, "Output Directory: %s\n", job.OutputDir)
			fmt.Fprintf(errorLogFile, "Duration: %v\n", duration)
			fmt.Fprintf(errorLogFile, "\n--- Error Details ---\n")
			fmt.Fprintf(errorLogFile, "%s\n", analysisErr.Error())
			fmt.Fprintf(errorLogFile, "\n========================================\n")

			// Ensure it's written to disk
			errorLogFile.Sync()
		}

		if s.sessionManager != nil {
			s.sessionManager.UpdateSessionStatus(job.SessionID, StatusFailed, fmt.Sprintf("Analysis failed: %v", analysisErr), errorLogPath)
		} else {
			s.SetFileError(job.InputFile, fmt.Sprintf("Analysis failed: %v", analysisErr), errorLogPath)
		}
		return
	}

	log.Printf("[WebUI] Analysis completed for session %s (duration: %v)", job.SessionID, duration)

	// ==================================================================================
	// CRITICAL: Memory cleanup after each job to prevent OOM in long-running service
	// Same cleanup logic as used in multi-file processing to release accumulated state
	// ==================================================================================
	log.Printf("[WebUI] Starting memory cleanup for session %s...", job.SessionID)

	runtime.GC()
	debug.FreeOSMemory()

	// Report memory usage after cleanup
	runtime.ReadMemStats(&m)
	numGoroutines = runtime.NumGoroutine()
	log.Printf("[WebUI] Memory after cleanup (session %s): Heap Alloc=%s, Heap Sys=%s, Goroutines=%d",
		job.SessionID, humanize.Bytes(m.HeapAlloc), humanize.Bytes(m.HeapSys), numGoroutines)
	log.Printf("[WebUI] Memory cleanup completed for session %s", job.SessionID)
	s.finishCaptureJob(job, duration)
}

// serviceStorage lists the directories below the data directory that hold one
// entry per session.
var serviceStorage = [...]string{"uploads", "results"}

// cleanupRoutine removes expired sessions and stale files at startup and then
// periodically (service mode only).
func (s *Server) cleanupRoutine() {
	defer s.wg.Done()

	if s.serviceConfig == nil {
		return
	}

	ticker := time.NewTicker(time.Duration(s.serviceConfig.CleanupInterval) * time.Minute)
	defer ticker.Stop()

	s.logFirstCleanup()
	for {
		s.removeExpiredSessions()
		s.removeStaleFiles()

		select {
		case <-ticker.C:
		case <-s.shutdownChan:
			log.Println("[WebUI] Cleanup routine shutting down")
			return
		}
	}
}

// removeExpiredSessions drops expired sessions together with their files.
func (s *Server) removeExpiredSessions() {
	if s.sessionManager == nil {
		return
	}
	expired := s.sessionManager.CleanupExpiredSessions()
	for _, sessionID := range expired {
		_, errs := s.deleteSessionFiles(sessionID)
		for _, err := range errs {
			log.Printf("[WebUI] Error removing expired session: %s", err)
		}
	}
	if len(expired) > 0 {
		log.Printf("[WebUI] Cleaned up %d expired sessions", len(expired))
	}
}

// deleteSessionFiles removes a session's upload and derived output. It returns
// the removed paths and any errors. os.Root keeps the removal inside the
// storage directories; symlinks are removed, never followed.
func (s *Server) deleteSessionFiles(sessionID string) (removed, errs []string) {
	for _, dir := range serviceStorage {
		base := filepath.Join(s.serviceConfig.DataDir, dir)
		path := filepath.Join(base, sessionID)
		root, err := os.OpenRoot(base)
		if err == nil {
			err = root.RemoveAll(sessionID)
			root.Close()
		}
		if err != nil {
			errs = append(errs, path+": "+err.Error())
			continue
		}
		removed = append(removed, path)
	}
	clearOwnedAnalysisCaches(filepath.Join(s.serviceConfig.DataDir, "results", sessionID))
	s.mu.Lock()
	delete(s.failedReproductions, failureReproductionKey(true, sessionID, ""))
	s.mu.Unlock()
	return removed, errs
}

// storedDir is a directory whose entries are removed once older than cutoff.
type storedDir struct {
	name   string
	cutoff time.Time
}

func (s *Server) storedDirs() []storedDir {
	// An upload has files shortly before it has a session.
	cutoff := time.Now().Add(-max(time.Duration(s.serviceConfig.SessionExpiry)*time.Minute, time.Minute))
	issueRetention := s.serviceConfig.IssueRetention
	if issueRetention <= 0 {
		issueRetention = defaultIssueRetention
	}
	dirs := make([]storedDir, 0, len(serviceStorage)+1)
	for _, name := range serviceStorage {
		dirs = append(dirs, storedDir{name, cutoff})
	}
	return append(dirs, storedDir{issuesDir, time.Now().Add(-issueRetention)})
}

// openStored opens a storage directory; nil means there is nothing to clean up.
func (s *Server) openStored(name string) *os.Root {
	root, err := os.OpenRoot(filepath.Join(s.serviceConfig.DataDir, name))
	if err != nil {
		if name != issuesDir || !errors.Is(err, fs.ErrNotExist) {
			log.Printf("[WebUI] Cannot open %s for cleanup: %v", name, err)
		}
		return nil
	}
	return root
}

// logFirstCleanup records what the first cleanup after a start will remove, for
// all directories, before any of it is removed.
func (s *Server) logFirstCleanup() {
	if s.sessionManager != nil {
		logCleanup("expired sessions", s.sessionManager.expiredUploads())
	}
	for _, dir := range s.storedDirs() {
		root := s.openStored(dir.name)
		if root == nil {
			continue
		}
		var stored []time.Time
		for _, entry := range s.staleEntries(root, dir.cutoff) {
			stored = append(stored, entry.stored)
		}
		root.Close()
		logCleanup("stale entries in "+dir.name, stored)
	}
}

func logCleanup(what string, stored []time.Time) {
	if len(stored) == 0 {
		log.Printf("[WebUI] First cleanup: 0 %s", what)
		return
	}
	age := func(t time.Time) time.Duration { return time.Since(t).Round(time.Minute) }
	log.Printf("[WebUI] First cleanup: removing %d %s, age %s to %s", len(stored), what,
		age(slices.MaxFunc(stored, time.Time.Compare)), age(slices.MinFunc(stored, time.Time.Compare)))
}

// removeStaleFiles removes stored entries that belong to no session, such as
// those of earlier runs, and issue reports, once their retention time is over.
func (s *Server) removeStaleFiles() {
	for _, dir := range s.storedDirs() {
		root := s.openStored(dir.name)
		if root == nil {
			continue
		}
		if removed := s.removeStaleEntries(root, dir.cutoff); removed > 0 {
			log.Printf("[WebUI] Cleaned up %d stale entries in %s", removed, dir.name)
		}
		root.Close()
	}
}

type staleEntry struct {
	name   string
	stored time.Time
}

func (s *Server) staleEntries(root *os.Root, cutoff time.Time) []staleEntry {
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		log.Printf("[WebUI] Cannot list %s for cleanup: %v", root.Name(), err)
		return nil
	}
	var stale []staleEntry
	for _, entry := range entries {
		if ruleReplayCanceled(s.shutdownChan, nil) {
			break
		}
		name := entry.Name()
		if s.sessionManager != nil {
			if _, tracked := s.sessionManager.GetSession(name); tracked {
				continue
			}
		}
		info, err := root.Lstat(name)
		if err != nil {
			continue
		}
		stored := info.ModTime()
		var session SessionInfo
		if info.IsDir() && readRootJSON(root, filepath.Join(name, "session.json"), &session) == nil {
			stored = session.UploadTimestamp
		}
		if stored.Before(cutoff) {
			stale = append(stale, staleEntry{name, stored})
		}
	}
	return stale
}

func (s *Server) removeStaleEntries(root *os.Root, cutoff time.Time) int {
	removed := 0
	for _, entry := range s.staleEntries(root, cutoff) {
		if ruleReplayCanceled(s.shutdownChan, nil) {
			break
		}
		if err := root.RemoveAll(entry.name); err != nil {
			log.Printf("[WebUI] Error removing stale entry %s: %v", entry.name, err)
			continue
		}
		removed++
	}
	return removed
}
