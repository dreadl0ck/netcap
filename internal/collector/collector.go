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

// Package collector provides a mechanism to collect network packets from a network interface on macOS, linux and windows
package collector

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gogo/protobuf/proto"

	"github.com/dustin/go-humanize"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/mgutz/ansi"
	"github.com/prometheus/client_golang/prometheus"
	"go.uber.org/zap"

	"github.com/dreadl0ck/netcap/internal/table"

	"github.com/dreadl0ck/netcap/defaults"
	"github.com/dreadl0ck/netcap/internal/behavior"
	"github.com/dreadl0ck/netcap/internal/decoder/core"
	"github.com/dreadl0ck/netcap/internal/decoder/packet"
	"github.com/dreadl0ck/netcap/internal/decoder/stream/service"
	"github.com/dreadl0ck/netcap/internal/decoder/stream/tcp"
	"github.com/dreadl0ck/netcap/internal/decoder/stream/udp"
	decoderutils "github.com/dreadl0ck/netcap/internal/decoder/utils"
	"github.com/dreadl0ck/netcap/internal/deviceprofile"
	"github.com/dreadl0ck/netcap/internal/dnscontext"
	"github.com/dreadl0ck/netcap/internal/enrichment"
	"github.com/dreadl0ck/netcap/internal/evidence"
	"github.com/dreadl0ck/netcap/internal/filter"
	"github.com/dreadl0ck/netcap/internal/flowexport"
	"github.com/dreadl0ck/netcap/internal/identity"
	"github.com/dreadl0ck/netcap/internal/label/manager"
	"github.com/dreadl0ck/netcap/internal/linkaudit"
	"github.com/dreadl0ck/netcap/internal/netio"
	"github.com/dreadl0ck/netcap/internal/networkdetect"
	"github.com/dreadl0ck/netcap/internal/osrelease"
	"github.com/dreadl0ck/netcap/internal/packetview"
	"github.com/dreadl0ck/netcap/internal/performance"
	"github.com/dreadl0ck/netcap/internal/reassembly"
	"github.com/dreadl0ck/netcap/internal/rules"
	"github.com/dreadl0ck/netcap/internal/utils"
	"github.com/dreadl0ck/netcap/types"
)

// errInvalidOutputDirectory indicates that a file path was supplied instead of a directory.
var errInvalidOutputDirectory = errors.New("expected a directory, but got a file for output path")

// headerPrinted tracks whether the netcap header has been printed to prevent duplicate headers
// when processing multiple input files
var (
	headerPrinted     bool
	headerPrintedLock sync.Mutex
)

// Collector provides an interface to collect data from PCAP or a network interface.
// this structure has an optimized field order to avoid excessive padding.
type Collector struct {
	outputReplacement      *outputReplacement
	enrichmentSnapshot     *enrichment.Snapshot
	recordObserverHandle   *atomic.Pointer[recordCallback]
	userRecordObserver     func(proto.Message)
	analysisMu             sync.Mutex
	hostIdentity           *identity.Engine
	recordScopes           map[string]recordScope
	ipScopes               map[string]recordScope
	osReleases             map[string]osrelease.Release
	browserOSReleases      map[string]browserOSClaim
	removeOSObserver       func()
	applicationRecords     []networkdetect.ApplicationObservation
	applicationDetector    *networkdetect.ApplicationEngine
	applicationQueuedBytes int64
	applicationPeakBytes   int64
	applicationQueueDrops  uint64
	reassemblyPageBudget   *reassembly.PageBudget
	streamStateBudget      *core.StateBudget
	tcpFactory             *tcp.Factory
	offlineWatermark       time.Time
	offlineMaintenance     time.Time
	offlineLatePackets     uint64
	analysisOverflow       uint64
	analysisUnscoped       uint64
	captureLifecycle
	registeredMetrics      []prometheus.Collector
	restoreDecoders        func()
	mu                     sync.Mutex
	statMutex              sync.Mutex
	acceptingPackets       bool
	current                int64
	numPacketsLast         int64
	totalBytesWritten      int64
	numPackets             int64
	numWorkers             int
	workers                []chan gopacket.Packet
	dispatchMu             sync.Mutex            // admission, controls, and assembler lifecycle
	packetPipeline         *packetview.Processor // protected by dispatchMu
	linkReconstruction     *linkReconstructor
	industrial             *industrialCapture
	linkProfiles           *deviceprofile.Config
	behaviorHealthMu       sync.Mutex
	behaviorCaptureHealth  behavior.CaptureHealth
	behaviorQueueDrops     uint64
	behaviorPackets        uint64
	behaviorDeliveryHealth func() *behavior.DeliveryHealth
	workersWG              sync.WaitGroup
	workersStopped         bool
	admittedPackets        uint64
	snapshots              connectionSchedule
	admittedBytes          uint64 // captured bytes, excluding wire truncation and file framing
	start                  time.Time

	// when running multiple epochs, the timestamp of the first run can be preserved.
	startFirst               time.Time
	assemblers               []*reassembly.Assembler
	goPacketDecoders         map[gopacket.LayerType][]*packet.GoPacketDecoder
	packetDecoders           []packet.DecoderAPI
	liveKernelStats          func() // samples libpcap counters; set before the periodic flush starts
	streamDecoders           []core.StreamDecoderAPI
	abstractDecoders         []core.DecoderAPI
	progressString           string
	unkownPcapWriterAtomic   *atomicPcapGoWriter
	unknownPcapFile          *os.File
	errorsPcapWriterBuffered *bufio.Writer
	errorsPcapWriterAtomic   *atomicPcapGoWriter
	errorsPcapFile           *os.File
	errorLogFile             *os.File
	unknownProtosAtomic      *decoderutils.AtomicCounterMap
	allProtosAtomic          *decoderutils.AtomicCounterMap
	files                    map[string]string
	inputSize                int64
	inputFileBytes           *atomic.Int64
	unkownPcapWriterBuffered *bufio.Writer
	config                   *Config
	errorMap                 *decoderutils.AtomicCounterMap
	wg                       sync.WaitGroup
	shutdown                 bool
	isLive                   bool
	logFilesClosed           atomic.Bool    // track if log files have been closed
	signalChan               chan os.Signal // signal channel for cleanup
	signalStop               func()         // function to stop signal handling and cleanup goroutines
	signalExitHook           func() error

	// logging
	log           *zap.Logger // collector.log
	netcapLog     *log.Logger // netcap.log
	netcapLogFile *os.File

	zapLoggers      []*zap.Logger
	logFileHandles  []*os.File
	atomicLogLevels []*zap.AtomicLevel // atomic levels for runtime log level changes

	InputFile string
	PrintTime bool
	Bpf       string

	Epochs    int
	numEpochs int

	// throughput measurements in timestamps mapped to packets per second values
	pps map[time.Time]float64

	// interval for tracking collector stats
	statsInterval time.Duration

	// performance tracker
	perfTracker *performance.Tracker

	// filtering and rules
	filterPrograms             map[types.Type]*filter.CompiledFilter
	rulesEngine                *rules.Engine
	rulesErrorMu               sync.Mutex
	rulesError                 error
	filteredCount              int64
	alertCount                 int64
	behaviorEngine             *behavior.Engine
	behaviorScope              behavior.Scope
	behaviorError              error
	flowExports                *flowexport.Recorder
	flowExportPorts            map[layers.UDPPort]bool
	flowExportError            error
	flowIngressOrdinal         uint64
	captureEvidence            *evidence.Capture
	dnsContext                 *dnscontext.Tracker
	captureEvidenceError       error
	artifactAnalysisError      error
	artifactAnalysisStarted    atomic.Bool
	captureRunError            error
	captureCoverageError       error
	reassemblyCoverageError    error
	auditStages                []evidence.AuditStage
	decoderLedger              []evidence.DecoderCapability
	captureKind, captureSource string
	heldBeacons                []*types.Alert // c2.beacon rows awaiting cross-detector tagging (offline only)
	captureLinkType            layers.LinkType
	captureComplete            bool
	captureInputStatus         string
	networkDetector            *networkdetect.Engine
	networkAlertWriter         *rules.FileAlertWriter
	networkDetectionError      error
}

// GetTotalBytesWritten returns the total bytes written to disk.
func (c *Collector) GetTotalBytesWritten() int64 {
	c.statMutex.Lock()
	defer c.statMutex.Unlock()
	return c.totalBytesWritten
}

// SetFilterExpression sets a filter expression for a specific record type.
func (c *Collector) SetFilterExpression(expression string, recordType types.Type) error {
	if c.filterPrograms == nil {
		c.filterPrograms = make(map[types.Type]*filter.CompiledFilter)
	}

	program, err := filter.CompileExpression(expression, recordType)
	if err != nil {
		return fmt.Errorf("failed to compile filter for %s: %w", recordType.String(), err)
	}

	c.filterPrograms[recordType] = &filter.CompiledFilter{
		Program:    program,
		RecordType: recordType,
		Expression: expression,
	}

	c.log.Info("compiled filter expression", zap.String("type", recordType.String()), zap.String("expression", expression))
	return nil
}

// SetRulesEngine sets the rules engine for alert generation.
func (c *Collector) SetRulesEngine(engine *rules.Engine) {
	c.rulesEngine = engine
	// Connect the performance tracker to the rules engine
	if c.perfTracker != nil {
		engine.SetPerformanceTracker(c.perfTracker)
	}
	// c.log may not be initialized yet: SetRulesEngine can be called before
	// the collector's logger is set up during Init(). Guard against a nil
	// logger to avoid a panic on the CLI `net capture -rules ...` path.
	if c.log != nil {
		c.log.Info("rules engine enabled")
	}
}

// ReloadRulesEngine reloads the rules engine configuration from disk.
// This is used when rules are updated via the webUI at runtime.
func (c *Collector) ReloadRulesEngine() error {
	if c.rulesEngine == nil {
		return nil // No rules engine to reload
	}

	// Get the rules folder path - use output directory
	rulesFolder := filepath.Join(c.config.DecoderConfig.Out, "rules")

	// Load all rule files from the rules folder
	config := &rules.Config{
		Rules: make([]*rules.Rule, 0),
	}

	entries, err := os.ReadDir(rulesFolder)
	if err != nil {
		return fmt.Errorf("failed to read rules folder: %w", err)
	}

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yml") {
			continue
		}

		filePath := filepath.Join(rulesFolder, entry.Name())
		fileConfig, err := rules.LoadRulesFromFile(filePath)
		if err != nil {
			c.log.Warn("failed to load rules file", zap.String("file", entry.Name()), zap.Error(err))
			continue
		}

		// Add rules from this file to the overall config
		config.Rules = append(config.Rules, fileConfig.Rules...)
	}

	// Update the rules engine with the new config
	if err := c.rulesEngine.UpdateConfig(config); err != nil {
		return fmt.Errorf("failed to update rules engine: %w", err)
	}

	c.log.Info("rules engine reloaded", zap.Int("total_rules", len(config.Rules)))
	return nil
}

// ShouldWriteRecord checks if a record should be written based on the filter.
// Returns true if the record passes the filter (or no filter is set).
func (c *Collector) ShouldWriteRecord(record types.AuditRecord) bool {
	if c.filterPrograms == nil {
		return true
	}

	recordType := record.NetcapType()
	compiledFilter, hasFilter := c.filterPrograms[recordType]
	if !hasFilter {
		return true
	}

	match, err := filter.EvaluateExpression(compiledFilter.Program, record)
	if err != nil {
		c.log.Warn("filter evaluation error", zap.String("type", recordType.String()), zap.Error(err))
		return true // On error, allow the record through
	}

	if !match {
		atomic.AddInt64(&c.filteredCount, 1)
	}

	return match
}

// EvaluateRules evaluates all rules against a record and generates alerts if matched.
func (c *Collector) EvaluateRules(record types.AuditRecord) {
	c.EvaluateRulesWithMetrics(record)
}

// EvaluateRulesWithMetrics evaluates rules and returns the number of alerts generated.
// This is used by the FilteringWriter to track metrics.
func (c *Collector) EvaluateRulesWithMetrics(record types.AuditRecord) int {
	return c.evaluateRulesWithScope(record, "")
}

func (c *Collector) evaluateRulesWithScope(record types.AuditRecord, scope string) int {
	if c.rulesEngine == nil {
		return 0
	}

	alertsGenerated, err := c.evaluateObservedRules(record, scope)
	if alertsGenerated > 0 {
		atomic.AddInt64(&c.alertCount, int64(alertsGenerated))
	}
	if err != nil {
		c.rulesErrorMu.Lock()
		if c.rulesError == nil {
			c.rulesError = err
		}
		c.rulesErrorMu.Unlock()
		if c.log != nil {
			c.log.Warn("rules evaluation error", zap.String("type", record.NetcapType().String()), zap.Error(err))
		}
	}

	return alertsGenerated
}

// WrapWritersWithFiltering wraps all decoder writers with FilteringWriters.
// This should be called after decoders are initialized and before processing starts.
func (c *Collector) WrapWritersWithFiltering() {
	// Only wrap if we have filters or rules
	if len(c.filterPrograms) == 0 && c.rulesEngine == nil {
		return
	}

	c.log.Info("wrapping decoder writers with filtering/rules support")

	// Wrap GoPacket decoders
	for _, decoderSlice := range c.goPacketDecoders {
		for _, decoder := range decoderSlice {
			originalWriter := decoder.GetWriter()
			decoder.SetWriter(NewFilteringWriter(originalWriter, c))
		}
	}

	// Wrap packet decoders
	for _, decoder := range c.packetDecoders {
		originalWriter := decoder.GetWriter()
		decoder.SetWriter(NewFilteringWriter(originalWriter, c))
	}

	// Wrap stream decoders
	for _, decoder := range c.streamDecoders {
		originalWriter := decoder.GetWriter()
		decoder.SetWriter(NewFilteringWriter(originalWriter, c))
	}

	// Wrap abstract decoders
	for _, decoder := range c.abstractDecoders {
		originalWriter := decoder.GetWriter()
		decoder.SetWriter(NewFilteringWriter(originalWriter, c))
	}
}

// GetTotalAuditRecords returns the total number of audit records generated.
func (c *Collector) GetTotalAuditRecords() int64 {
	var total int64

	// Count GoPacket decoder records
	for k, v := range c.allProtosAtomic.Snapshot() {
		if k != "Payload" {
			total += v
		}
	}

	// Count packet decoder records
	for _, d := range c.packetDecoders {
		total += d.NumRecords()
	}

	// Count stream decoder records
	for _, d := range c.streamDecoders {
		total += d.NumRecords()
	}

	// Count abstract decoder records
	for _, d := range c.abstractDecoders {
		total += d.NumRecords()
	}

	return total
}

// New returns a new Collector instance.
func New(config Config) *Collector {
	if config.DecoderConfig != nil {
		config.DecoderConfig = config.DecoderConfig.Clone()
	}
	if config.OutDirPermission == 0 {
		config.OutDirPermission = defaults.DirectoryPermission
	}

	if config.Workers <= 0 {
		config.Workers = defaultWorkers()
	}

	c := &Collector{
		unknownProtosAtomic: decoderutils.NewAtomicCounterMap(),
		allProtosAtomic:     decoderutils.NewAtomicCounterMap(),
		errorMap:            decoderutils.NewAtomicCounterMap(),
		files:               map[string]string{},
		config:              &config,
		start:               time.Now(),
		numEpochs:           1,
		pps:                 map[time.Time]float64{},
		statsInterval:       5 * time.Second,
		perfTracker:         performance.NewTracker(),
	}
	if config.DecoderConfig != nil {
		c.userRecordObserver = config.DecoderConfig.RecordObserver
	}

	return c
}

// recoverFromPanic handles panic recovery, logs the panic to netcap.log, and triggers cleanup.
func (c *Collector) recoverFromPanic() {
	if r := recover(); r != nil {
		// Get the stack trace
		stackTrace := debug.Stack()

		// Log to netcap.log if available
		if c.netcapLog != nil {
			c.netcapLog.Printf("PANIC during pcap processing: %v\n", r)
			c.netcapLog.Printf("Stack trace:\n%s\n", string(stackTrace))
		}

		// Also log to collector.log if available
		if c.log != nil {
			c.log.Error("PANIC during pcap processing",
				zap.Any("panic", r),
				zap.String("stackTrace", string(stackTrace)),
			)
		}

		// Ensure all files are flushed to disk
		if c.netcapLogFile != nil {
			_ = c.netcapLogFile.Sync()
		}

		// Print to stderr for visibility
		fmt.Fprintf(os.Stderr, "\n\nPANIC during pcap processing: %v\n", r)
		fmt.Fprintf(os.Stderr, "Stack trace:\n%s\n", string(stackTrace))
		fmt.Fprintf(os.Stderr, "Panic details have been written to netcap.log\n")

		// Trigger cleanup to close and flush all files
		// Use force=true to ensure cleanup happens even if there's an error
		c.cleanup(true)

		// Exit with error code
		os.Exit(1)
	}
}

// stopWorkers halts all workers.
func (c *Collector) stopWorkers() {
	c.dispatchMu.Lock()
	c.acceptingPackets = false
	if c.packetPipeline != nil {
		c.packetPipeline.Reset()
		if c.log != nil {
			c.log.Info("packet pipeline outcomes", zap.Any("stats", c.packetPipeline.Stats()))
		}
	}
	if !c.workersStopped {
		if c.linkReconstruction != nil {
			c.linkReconstruction.finish()
			for _, event := range c.linkReconstruction.drainEvents() {
				c.queuePacketViews(event, packetview.Result{Evidence: []gopacket.Packet{event}}, nil)
			}
		}
		c.workersStopped = true
		for _, w := range c.workers {
			w <- nil
		}
	}
	c.dispatchMu.Unlock()
	c.workersWG.Wait()
}

func (c *Collector) closePacketAdmission() {
	c.dispatchMu.Lock()
	c.acceptingPackets = false
	c.dispatchMu.Unlock()
}

// SetSignalExitHook installs command finalization before a handled signal exits.
// Set it before starting capture. Normal cleanup does not call it (multi-input commands).
func (c *Collector) SetSignalExitHook(hook func() error) {
	c.signalExitHook = hook
}

func (c *Collector) finishSignalShutdown() int {
	c.cleanup(true)
	if c.artifactAnalysisError != nil {
		log.Printf("artifact shutdown: %v", c.artifactAnalysisError)
		return 1
	}
	if c.signalExitHook != nil {
		if err := c.signalExitHook(); err != nil {
			log.Printf("signal shutdown finalization: %v", err)
			return 1
		}
	}
	return 0
}

// handleSignals catches signals and runs the cleanup
// SIGQUIT is not caught, to allow debugging by producing a stack and goroutine trace.
func (c *Collector) handleSignals() {
	c.signalChan = make(chan os.Signal, 1)
	signal.Notify(c.signalChan, syscall.SIGINT, syscall.SIGTERM)

	// Store cleanup function to stop signal handling
	c.signalStop = func() {
		signal.Stop(c.signalChan)
		close(c.signalChan)
	}

	// start signal handler and cleanup routine
	c.backgroundWG.Add(1)
	go func() {
		defer c.backgroundWG.Done()
		var sig os.Signal
		select {
		case <-c.runCtx.Done():
			return
		case received, ok := <-c.signalChan:
			if !ok {
				return
			}
			sig = received
		}

		c.printlnStdOut("\nreceived signal:", sig)
		c.printlnStdOut("exiting")
		c.log.Info("received signal", zap.String("sig", sig.String()))

		go func() {
			sign, ok := <-c.signalChan
			if !ok {
				// Channel closed, exit goroutine
				return
			}
			fmt.Println("force quitting, signal:", sign)
			os.Exit(0)
		}()

		// Cleanup joins this handler, so it must run in a separate goroutine.
		go func() {
			os.Exit(c.finishSignalShutdown())
		}()
	}()

	if c.config.HTTPShutdownEndpoint {
		c.printlnStdOut("serving http shutdown endpoint")
		go c.serveCleanupHTTPEndpoint()
	}
}

func (c *Collector) serveCleanupHTTPEndpoint() {
	var (
		cleanupTriggered bool
		cleanupMu        sync.Mutex
	)

	http.HandleFunc("/cleanup", func(w http.ResponseWriter, r *http.Request) {
		var force bool

		// sync access
		cleanupMu.Lock()
		force = cleanupTriggered
		cleanupMu.Unlock()

		// second time cleanup request will force shutdown
		if force {
			c.log.Info("shutdown forced via local http endpoint from", zap.String("userAgent", r.UserAgent()), zap.String("addr", r.RemoteAddr))

			// triggered once already. now force shutdown
			c.printlnStdOut("force quitting")

			// reply OK
			// TODO: hold the connection open until the stream processing is going on.
			// This way the Stop command could flush the latest audit records to maltego once the netcap process exited.
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK"))

			// do this in the background to allow the http request handler to finish cleanly
			go func() {
				time.Sleep(1 * time.Second)
				os.Exit(0)
			}()

			return
		}

		// first time shutdown triggered
		cleanupMu.Lock()
		cleanupTriggered = true
		cleanupMu.Unlock()

		c.log.Info("shutdown request received via local http endpoint from", zap.String("userAgent", r.UserAgent()), zap.String("addr", r.RemoteAddr))

		c.cleanup(true)

		// reply OK
		// TODO: hold the connection open until the stream processing is going on.
		// This way the Stop command could flush the latest audit records to maltego once the netcap process exited.
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))

		go func() {
			time.Sleep(1 * time.Second)
			os.Exit(0)
		}()
	})

	err := http.ListenAndServe("127.0.0.1:60589", nil)
	if err != nil {
		log.Fatal(
			"failed to bind http shutdown endpoint:\n",
			err,
			"\n > This usually happens when multiple instances of NETCAP are running,",
			"\n > or another service is blocking port 60589.",
			"\n > Please quit all remaining NETCAP processes and try again.",
			"\n > Running multiple processes in parallel is currently not possible,",
			"\n > due to the fixed shutdown endpoint port.",
		)
	}
}

// getSymmetricWorkerIndex calculates a worker index based on symmetric flow hashing.
// This ensures packets A->B and B->A are processed by the same worker.
func (c *Collector) getSymmetricWorkerIndex(p gopacket.Packet) int {
	if c.numWorkers <= 1 {
		return 0
	}

	var hash uint64
	hasFlow := false

	// Network Layer
	if nl := p.NetworkLayer(); nl != nil {
		hash = nl.NetworkFlow().FastHash()
		hasFlow = true
	}

	if tl := p.TransportLayer(); tl != nil {
		hash ^= tl.TransportFlow().FastHash()
		hasFlow = true
	}
	hash ^= packetview.ScopeHash(p)

	// A zero hash is valid; fall back only when no flow was identified. Packets
	// without any layer stay on their scope's worker: spreading them round robin
	// made the records built from them depend on worker timing.
	if !hasFlow {
		if ll := p.LinkLayer(); ll != nil {
			hash = ll.LinkFlow().FastHash()
		}
	}

	return int(hash % uint64(c.numWorkers))
}

// to decode incoming packets in parallel
// they are passed to several worker goroutines using flow sharding.
func (c *Collector) handlePacket(p gopacket.Packet) bool {
	return c.submitPacket(p, false)
}

// to decode incoming packets in parallel
// they are passed to several worker goroutines using flow sharding.
func (c *Collector) handlePacketTimeout(p gopacket.Packet) {
	c.submitPacket(p, true)
}

// submitPacket takes ownership even when admission is stopped or times out.
func (c *Collector) submitPacket(p gopacket.Packet, timeout bool) bool {
	c.dispatchMu.Lock()
	defer c.dispatchMu.Unlock()
	accepted := false
	defer func() {
		if !accepted {
			if pooled, ok := p.(gopacket.PooledPacket); ok {
				pooled.Dispose()
			}
		}
	}()
	if p == nil || !c.acceptingPackets || c.workersStopped || len(c.workers) == 0 {
		return false
	}
	var deadline <-chan time.Time
	if timeout {
		timer := time.NewTimer(3 * time.Second)
		defer timer.Stop()
		deadline = timer.C
	}
	// Capture metadata before transferring ownership to the worker.
	ref := p.Metadata().CaptureInfo.Timestamp
	timeAvailable := !inputPacketInfo(p.Metadata().CaptureInfo).NoTimestamp
	if c.snapshots.decoder != nil {
		// The packet about to be admitted is what reveals a crossed boundary.
		c.snapshots.available = c.flowIngressOrdinal + 1
		if source := inputPacketInfo(p.Metadata().CaptureInfo).Source.Ordinal; source != 0 {
			c.snapshots.available = source
		}
		if !ref.IsZero() {
			c.snapshots.availablePacketNS = ref.UnixNano()
		}
	}
	if c.snapshots.decoder != nil && !c.beforeSnapshotPacket(ref, timeAvailable) {
		return false
	}
	if timeAvailable {
		ref = c.advanceCaptureTime(ref)
	}
	capturedBytes := uint64(len(p.Data()))
	// Observe ingress serially before pooled-packet ownership moves to a worker.
	c.flowIngressOrdinal++
	ordinal := c.flowIngressOrdinal
	if source := inputPacketInfo(p.Metadata().CaptureInfo).Source.Ordinal; source != 0 {
		ordinal = source
	}
	c.observeCaptureEvidence(p)
	if c.packetPipeline == nil {
		limits := packetview.DefaultLimits()
		if c.config != nil && c.config.DecoderConfig != nil {
			limits.Checksum = c.config.DecoderConfig.Checksum
			limits.DisableIPv4Defrag = !c.config.DecoderConfig.DefragIPv4
		}
		c.packetPipeline = packetview.New(limits)
	}
	var children []gopacket.Packet
	handledLink := false
	views := packetview.Result{}
	if c.linkReconstruction != nil {
		c.linkReconstruction.advance(p, ordinal)
	}
	if p.Layer(layers.LayerTypeUSB) != nil {
		if c.linkReconstruction == nil {
			c.linkReconstruction = &linkReconstructor{profiles: c.linkProfiles}
		}
		link := uint32(c.captureLinkType)
		for _, item := range p.Metadata().CaptureInfo.AncillaryData {
			if value, ok := item.(layers.LinkType); ok {
				link = uint32(value)
				break
			}
		}
		c.linkReconstruction.enrichUSB(p, link, ordinal)
	}
	if frame, ok := p.Layer(linkaudit.LayerLinkFrame).(*linkaudit.LinkFrame); ok && (frame.Type == 209 || frame.Type == 300) && c.linkProfiles != nil {
		if c.linkReconstruction == nil {
			c.linkReconstruction = &linkReconstructor{profiles: c.linkProfiles}
		}
		c.linkReconstruction.enrichDeviceProfile(p, frame, ordinal)
	}
	if frame, ok := p.Layer(linkaudit.LayerLinkFrame).(*linkaudit.LinkFrame); ok && (frame.ALP != nil || frame.Type == 3 || frame.Type == 243 || frame.Type == 187 || frame.Type == 201 || frame.Type == 165 && frame.Fields["frame_type"] == "34") && p.ErrorLayer() == nil {
		handledLink = true
		if c.linkReconstruction == nil {
			c.linkReconstruction = &linkReconstructor{profiles: c.linkProfiles}
		}
		if frame.ALP != nil {
			children = c.linkReconstruction.process(p, frame, ordinal)
		} else if frame.Type == 243 {
			c.linkReconstruction.enrichMPEGTS(p, frame, ordinal)
		} else if frame.Type == 187 || frame.Type == 201 {
			c.linkReconstruction.enrichHCI(p, frame, ordinal)
		} else if frame.Type == 3 {
			children = c.linkReconstruction.processAX25(p, frame, ordinal)
		} else {
			children = c.linkReconstruction.processLoBAC(p, frame, ordinal)
		}
		views.Evidence = []gopacket.Packet{linkEvidence(p, frame, ordinal)}
	} else {
		views = c.packetPipeline.Process(p, ordinal)
	}
	if c.linkReconstruction != nil {
		for _, event := range c.linkReconstruction.drainEvents() {
			if !c.queuePacketViews(event, packetview.Result{Evidence: []gopacket.Packet{event}}, deadline) {
				c.linkReconstruction.err = fmt.Errorf("link reconstruction event dispatch timed out")
				if c.runCancel != nil {
					c.runCancel()
				}
			}
		}
	}
	atomic.AddInt64(&c.current, 1)
	accepted = c.queuePacketViews(p, views, deadline)
	if !accepted {
		atomic.AddInt64(&c.current, -1)
		if handledLink {
			c.linkReconstruction.err = fmt.Errorf("link source packet dispatch timed out")
			if c.runCancel != nil {
				c.runCancel()
			}
		}
		return false
	}
	c.admittedPackets++
	c.admittedBytes += capturedBytes
	for _, child := range children {
		if frame, ok := child.Layer(linkaudit.LayerLinkFrame).(*linkaudit.LinkFrame); ok && frame.Type == 243 {
			c.linkReconstruction.enrichMPEGTS(child, frame, ordinal)
		}
		if !c.queuePacketViews(child, c.packetPipeline.Process(child, ordinal), deadline) {
			c.linkReconstruction.err = fmt.Errorf("derived link packet dispatch timed out")
			if c.runCancel != nil {
				c.runCancel()
			}
			return false
		}
	}
	if c.linkReconstruction != nil && c.linkReconstruction.err != nil && c.runCancel != nil {
		c.runCancel()
	}
	if c.behaviorEngine != nil {
		c.behaviorPackets++
	}
	if c.snapshots.decoder != nil {
		c.snapshots.ordinal = ordinal
		c.snapshots.lastAdmitWall = time.Now()
		c.snapshots.idleFlushed = false
		if n := c.config.ConnectionSnapshotPackets; n > 0 && c.admittedPackets%n == 0 {
			c.snapshotConnections("packets", c.snapshots.watermark, ordinal)
		}
	}
	if c.config != nil && c.config.ReassembleConnections && c.config.DecoderConfig.FlushEvery > 0 {
		if c.admittedPackets%uint64(c.config.DecoderConfig.FlushEvery) == 0 {
			for _, w := range c.workers {
				w <- &workerControl{ref: ref}
			}
		}
	}
	return true
}

// Caller owns dispatchMu. Each work item owns its original packet independently.
func (c *Collector) queuePacketViews(p gopacket.Packet, views packetview.Result, deadline <-chan time.Time) bool {
	c.observeNormalizationIssues(p, views.Issues)
	route := p
	if logical := views.Packet; logical != nil {
		route = logical
		c.observeFlowExport(logical)
		if !packetview.TimeUnavailable(logical.Metadata().CaptureInfo) {
			c.observeBehavior(logical)
		}
		c.observeNetworkDetection(logical)
		if !packetview.TimeUnavailable(logical.Metadata().CaptureInfo) {
			c.observeDNSContext(logical)
		}
	}
	queued := p
	var industrial []industrialEvent
	if c.industrial != nil {
		industrial = c.industrial.observe(views.Packet, p)
	}
	if views.Packet != p || len(views.Evidence) > 0 || len(industrial) > 0 {
		queued = &packetWork{Packet: p, views: views, industrial: industrial, linkEvidence: views.Packet == nil && len(views.Evidence) == 1 && views.Evidence[0].Layer(linkaudit.LayerLinkFrame) != nil}
	}
	c.wg.Add(1)
	select {
	case c.workers[c.getSymmetricWorkerIndex(route)] <- queued:
		return true
	case <-deadline:
		c.behaviorQueueDrops++
		c.wg.Done()
		return false
	}
}

// PacketPipelineStats reports bounded normalization/defragmentation outcomes.
func (c *Collector) PacketPipelineStats() packetview.Stats {
	c.dispatchMu.Lock()
	defer c.dispatchMu.Unlock()
	if c.packetPipeline == nil {
		return packetview.Stats{}
	}
	return c.packetPipeline.Stats()
}

// print errors to stdout in red.
func (c *Collector) printErrors() {
	if c.config.DecoderConfig.Quiet {
		_, _ = fmt.Fprintln(c.netcapLogFile, c.getErrorSummary(), ansi.Reset)
	} else {
		_, _ = fmt.Println(ansi.Red, c.getErrorSummary(), ansi.Reset)
	}
}

// closes the logfile for errors.
func (c *Collector) closeErrorLogFile() {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Check if error log file is already closed
	if c.errorLogFile == nil {
		return
	}

	summary := c.getErrorSummary()

	_, err := c.errorLogFile.WriteString(summary)
	if err != nil {
		c.log.Error("failed to write stats into error log", zap.Error(err))
		return
	}

	// Get file info before closing to check if empty
	info, err := c.errorLogFile.Stat()
	if err != nil {
		c.log.Error("failed to stat error log", zap.Error(err))
	}

	fileName := c.errorLogFile.Name()

	// close file handle
	err = c.errorLogFile.Close()
	if err != nil {
		c.log.Error("failed to close error log", zap.Error(err))
		return
	}

	// Nil out the file handle to prevent double-close
	c.errorLogFile = nil

	// Remove error log file if it's empty (similar to how audit record files are handled)
	if info != nil && info.Size() == 0 {
		err = os.Remove(fileName)
		if err != nil {
			c.log.Error("failed to remove empty error log file", zap.String("file", fileName), zap.Error(err))
		}
	}
}

// stats prints collector statistics.
func (c *Collector) stats() {
	// Check if log file is still open
	if c.netcapLogFile == nil {
		return
	}

	var target io.Writer
	if c.config.DecoderConfig.Quiet {
		target = c.netcapLogFile
	} else {
		target = io.MultiWriter(os.Stderr, c.netcapLogFile)
	}

	var rows [][]string

	allProtos := c.allProtosAtomic.Snapshot()
	unknownProtos := c.unknownProtosAtomic.Snapshot()

	for k, v := range allProtos {
		// Skip records with 0 count
		if v == 0 {
			continue
		}

		if k == "Payload" {
			rows = append(rows, []string{k, fmt.Sprint(v), share(v, c.numPackets)})

			continue
		}

		if _, ok := unknownProtos[k]; ok {
			rows = append(rows, []string{"*" + k, fmt.Sprint(v), share(v, c.numPackets)})
		} else {
			rows = append(rows, []string{k, fmt.Sprint(v), share(v, c.numPackets)})
		}
	}

	numUnknown := len(unknownProtos)

	table.Render(target, []string{"GoPacketDecoder", "NumRecords", "Share"}, rows)

	// print legend if there are unknown protos
	// -1 for "Payload" layer
	if numUnknown-1 > 0 {
		if !c.config.DecoderConfig.Quiet {
			fmt.Println("* protocol supported by gopacket, but not implemented in netcap")
		}
	}

	if len(c.packetDecoders) > 0 {
		rows = [][]string{}
		for _, d := range c.packetDecoders {
			// Skip records with 0 count
			if d.NumRecords() > 0 {
				rows = append(rows, []string{d.GetName(), strconv.FormatInt(d.NumRecords(), 10), share(d.NumRecords(), c.numPackets)})
			}
		}

		if len(rows) > 0 {
			table.Render(target, []string{"PacketDecoder", "NumRecords", "Share"}, rows)
		}
	}

	if len(c.streamDecoders) > 0 {
		rows = [][]string{}
		for _, d := range c.streamDecoders {
			// Skip records with 0 count
			if d.NumRecords() > 0 {
				rows = append(rows, []string{d.GetName(), strconv.FormatInt(d.NumRecords(), 10), share(d.NumRecords(), c.numPackets)})
			}
		}

		if len(rows) > 0 {
			table.Render(target, []string{"StreamDecoder", "NumRecords", "Share"}, rows)
		}
	}

	if len(c.abstractDecoders) > 0 {
		rows = [][]string{}
		for _, d := range c.abstractDecoders {
			// Skip records with 0 count
			if d.NumRecords() > 0 {
				rows = append(rows, []string{d.GetName(), strconv.FormatInt(d.NumRecords(), 10), share(d.NumRecords(), c.numPackets)})
			}
		}

		if len(rows) > 0 {
			table.Render(target, []string{"AbstractDecoder", "NumRecords", "Share"}, rows)
		}
	}

	res := "-> total bytes of audit record data written to disk: " + humanize.Bytes(uint64(c.totalBytesWritten)) + "\n"

	if c.unkownPcapWriterAtomic != nil {
		if c.unkownPcapWriterAtomic.count > 0 {
			res += "-> " + share(c.unkownPcapWriterAtomic.count, c.numPackets) + " of packets (" + strconv.FormatInt(c.unkownPcapWriterAtomic.count, 10) + ") written to unknown.pcap\n"
		}
	}

	if c.errorsPcapWriterAtomic != nil {
		if c.errorsPcapWriterAtomic.count > 0 {
			res += "-> " + share(c.errorsPcapWriterAtomic.count, c.numPackets) + " of packets (" + strconv.FormatInt(c.errorsPcapWriterAtomic.count, 10) + ") written to errors.pcap\n"
		}
	}

	if _, err := fmt.Fprintln(target, res); err != nil {
		fmt.Println("failed to print stats:", err)
	}

	if c.config.DecoderConfig.SaveConns {
		_, _ = fmt.Fprintln(target, "saved TCP connections:", tcp.NumSavedTCPConns())
		_, _ = fmt.Fprintln(target, "saved UDP conversations:", udp.NumSavedUDPConns())
	}

	// dump label manager stats table if configured
	manager.Stats(target)

	// print tree view of encountered audit records
	c.printTreeView(target)
}

// printTreeView prints a hierarchical tree view of all encountered audit record types
// organized by their correct encapsulation level (Link -> Network -> Transport -> Application)
func (c *Collector) printTreeView(target io.Writer) {
	if c.config.DecoderConfig.Quiet {
		return
	}

	fmt.Fprintln(target, "\n========================================")
	fmt.Fprintln(target, "Encountered Audit Records (Tree View)")
	fmt.Fprintln(target, "========================================")

	// Organize encountered decoders by layer
	decodersByLayer := make(map[string][]string)

	// Collect GoPacket decoders with count > 0
	for k, v := range c.allProtosAtomic.Snapshot() {
		if v > 0 && k != "Payload" {
			layer := determineLayerForDecoder(k)
			decodersByLayer[layer] = append(decodersByLayer[layer], k)
		}
	}

	// Collect PacketDecoders with count > 0
	for _, d := range c.packetDecoders {
		if d.NumRecords() > 0 {
			name := d.GetName()
			layer := determineLayerForDecoder(name)
			decodersByLayer[layer] = append(decodersByLayer[layer], name)
		}
	}

	// Collect StreamDecoders with count > 0
	for _, d := range c.streamDecoders {
		if d.NumRecords() > 0 {
			decodersByLayer["Stream Decoders"] = append(decodersByLayer["Stream Decoders"], d.GetName())
		}
	}

	// Collect AbstractDecoders with count > 0
	for _, d := range c.abstractDecoders {
		if d.NumRecords() > 0 {
			decodersByLayer["Abstract Decoders"] = append(decodersByLayer["Abstract Decoders"], d.GetName())
		}
	}

	// Print hierarchical tree
	printEncapsulationTree(target, decodersByLayer)

	fmt.Fprintln(target)
}

// determineLayerForDecoder determines the OSI layer for a decoder based on its name
func determineLayerForDecoder(name string) string {
	nameLower := strings.ToLower(name)

	// Link Layer protocols
	linkLayerProtocols := []string{"ethernet", "arp", "dot1q", "dot11", "llc", "snap",
		"linklayerdiscovery", "ethernetctp", "fddi", "usb", "cisco", "nortel", "vlan"}
	for _, proto := range linkLayerProtocols {
		if strings.Contains(nameLower, proto) {
			return "Link Layer"
		}
	}

	// Network Layer protocols
	networkLayerProtocols := []string{"ipv4", "ipv6", "icmp", "ipsec", "igmp", "mpls", "gre"}
	for _, proto := range networkLayerProtocols {
		if strings.Contains(nameLower, proto) {
			return "Network Layer"
		}
	}

	// Transport Layer protocols
	transportLayerProtocols := []string{"tcp", "udp", "sctp"}
	for _, proto := range transportLayerProtocols {
		if strings.Contains(nameLower, proto) {
			return "Transport Layer"
		}
	}

	// Application Layer protocols
	applicationLayerProtocols := []string{"dns", "dhcp", "http", "tls", "ntp", "sip",
		"smtp", "pop3", "ssh", "lcm", "modbus", "ospf", "bfd", "eap", "cip", "enip",
		"geneve", "vxlan", "vrrp", "diameter", "connection", "deviceprofile", "ipprofile"}
	for _, proto := range applicationLayerProtocols {
		if strings.Contains(nameLower, proto) {
			return "Application Layer"
		}
	}

	return "Application Layer"
}

// printEncapsulationTree prints layers in a hierarchical tree structure
// matching the exact layout from net util -decoders
func printEncapsulationTree(target io.Writer, decodersByLayer map[string][]string) {
	// Print Link Layer at root
	fmt.Fprintln(target, "├── Link Layer")
	if decoders, ok := decodersByLayer["Link Layer"]; ok && len(decoders) > 0 {
		printDecoderList(target, decoders, "│   ", false, true) // hasChildLayer=true because Network Layer follows
	}

	// Print Network Layer as child of Link Layer
	fmt.Fprintln(target, "│   └── Network Layer")
	if decoders, ok := decodersByLayer["Network Layer"]; ok && len(decoders) > 0 {
		printDecoderList(target, decoders, "│       ", false, true) // hasChildLayer=true because Transport Layer follows
	}

	// Print Transport Layer as child of Network Layer
	fmt.Fprintln(target, "│       └── Transport Layer")
	if decoders, ok := decodersByLayer["Transport Layer"]; ok && len(decoders) > 0 {
		printDecoderList(target, decoders, "│           ", false, true) // hasChildLayer=true because Application Layer follows
	}

	// Print Application Layer as child of Transport Layer
	fmt.Fprintln(target, "│           └── Application Layer")
	if decoders, ok := decodersByLayer["Application Layer"]; ok && len(decoders) > 0 {
		printDecoderList(target, decoders, "│               ", true, false) // hasChildLayer=false, this is the end
	}

	// Print Stream Decoders at root level (if any exist)
	if decoders, ok := decodersByLayer["Stream Decoders"]; ok && len(decoders) > 0 {
		fmt.Fprintln(target, "│")
		fmt.Fprintln(target, "├── Stream Decoders")
		printDecoderList(target, decoders, "│   ", false, false) // hasChildLayer=false
	}

	// Print Abstract Decoders at root level (last one, if any exist)
	if decoders, ok := decodersByLayer["Abstract Decoders"]; ok && len(decoders) > 0 {
		fmt.Fprintln(target, "│")
		fmt.Fprintln(target, "└── Abstract Decoders")
		printDecoderList(target, decoders, "    ", true, false) // hasChildLayer=false
	}
}

// printDecoderList prints a list of decoders with the given indent
// hasChildLayer indicates if a child layer follows the decoder list
func printDecoderList(target io.Writer, decoders []string, indent string, isLast bool, hasChildLayer bool) {
	for i, decoder := range decoders {
		isLastDecoder := i == len(decoders)-1
		prefix := indent + "├──"
		// Only use └── if it's the last decoder AND there's no child layer following
		if isLastDecoder && !hasChildLayer {
			prefix = indent + "└──"
		}

		fmt.Fprintf(target, "%s %s\n", prefix, decoder)
	}
}

// updates the progress indicator and writes to stdout.
//func (c *Collector) printProgress() {
//	// increment atomic packet counter
//	atomic.AddInt64(&c.current, 1)
//
//	// must be locked, otherwise a race occurs when sending a SIGINT
//	//  and triggering wg.Wait() in another goroutine...
//	c.statMutex.Lock()
//
//	// increment wait group for packet processing
//	c.wg.Add(1)
//
//	// dont print message when collector is about to shutdown
//	if c.shutdown {
//		c.statMutex.Unlock()
//
//		return
//	}
//	c.statMutex.Unlock()
//
//	if c.current%1000 == 0 {
//		if !c.config.DecoderConfig.Quiet {
//			// using a strings.Builder for assembling string for performance
//			// TODO: could be refactored to use a byte slice with a fixed length instead
//			// TODO: add Builder to collector and flush it every cycle to reduce allocations
//			// also only print flows and collections when the corresponding decoders are active
//			var b strings.Builder
//
//			b.Grow(65)
//			b.WriteString("decoding packets... (")
//			b.WriteString(utils.Progress(c.current, c.numPackets))
//			b.WriteString(")")
//			// b.WriteString(strconv.Itoa(decoder.Flows.Size()))
//			// b.WriteString(" connections: ")
//			// b.WriteString(strconv.Itoa(decoder.Connections.Size()))
//			b.WriteString(" profiles: ")
//			b.WriteString(strconv.Itoa(decoder.DeviceProfiles.Size()))
//			b.WriteString(" packets: ")
//			b.WriteString(strconv.Itoa(int(c.current)))
//
//			// print
//			clearLine()
//
//			_, _ = os.Stdout.WriteString(b.String())
//		}
//	}
//}

// updates the progress indicator and writes to stdout periodically.
func (c *Collector) printProgressInterval() chan struct{} {
	stop := make(chan struct{})
	c.startBackground(func(ctx context.Context) {
		var quietProgressTicker *time.Ticker
		if c.config.DecoderConfig.Quiet && !c.config.DecoderConfig.PrintProgress {
			quietProgressTicker = time.NewTicker(5 * time.Second)
		}
		// Clean up ticker on exit
		defer func() {
			if quietProgressTicker != nil {
				quietProgressTicker.Stop()
			}
		}()

		statsTicker := time.NewTicker(c.statsInterval)
		defer statsTicker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-stop:
				return
			case <-statsTicker.C:
				// must be locked, otherwise a race occurs when sending a SIGINT
				// and triggering wg.Wait() in another goroutine...
				c.statMutex.Lock()

				// dont print message when collector is about to shutdown
				if c.shutdown {
					c.statMutex.Unlock()
					return
				}
				c.statMutex.Unlock()

				var (
					curr = atomic.LoadInt64(&c.current)
					num  = atomic.LoadInt64(&c.numPackets)
					last = atomic.LoadInt64(&c.numPacketsLast)
					pps  = int64(float64(curr-last) / c.statsInterval.Seconds())
				)
				progressCurr, progressTotal := c.progressCounts(curr, num)

				// update prometheus metric
				newPacketsPerSecond.WithLabelValues().Set(float64(pps))

				// track value for charting
				c.pps[time.Now()] = float64(pps)

				// update internal stats
				atomic.StoreInt64(&c.numPacketsLast, curr)

				// print to stderr
				if !c.config.DecoderConfig.Quiet || c.config.DecoderConfig.PrintProgress { // print
					c.clearLine()
					_, _ = fmt.Fprintf(os.Stderr,
						c.progressString,
						utils.Progress(progressCurr, progressTotal),
						// decoder.Flows.Size(), // TODO: fetch this info from stats?
						// decoder.Connections.Size(), // TODO: fetch this info from stats?
						packet.DeviceProfiles.Size(),
						service.Store.Size(),
						int(curr),
						pps,
					)
					c.log.Sugar().Infof(c.progressString,
						utils.Progress(progressCurr, progressTotal),
						// decoder.Flows.Size(), // TODO: fetch this info from stats?
						// decoder.Connections.Size(), // TODO: fetch this info from stats?
						packet.DeviceProfiles.Size(),
						service.Store.Size(),
						int(curr),
						pps)
				}
			case <-func() <-chan time.Time {
				if quietProgressTicker != nil {
					return quietProgressTicker.C
				}
				// Return a channel that never receives if ticker is nil
				return make(<-chan time.Time)
			}():
				// Log progress to netcap.log in quiet mode every minute
				c.statMutex.Lock()
				if c.shutdown {
					c.statMutex.Unlock()
					return
				}
				c.statMutex.Unlock()

				var (
					curr = atomic.LoadInt64(&c.current)
					num  = atomic.LoadInt64(&c.numPackets)
				)
				progressCurr, progressTotal := c.progressCounts(curr, num)

				if c.netcapLog != nil {
					c.netcapLog.Printf("progress: %s", utils.Progress(progressCurr, progressTotal))
				}
			}
		}
	})

	return stop
}

// assemble the progress string once, to reduce recurring allocations.
func (c *Collector) buildProgressString() {
	c.progressString = "decoding packets... (%s) profiles: %d services: %d total packets: %d pkts/sec %d"
}

// GetNumPackets returns the current number of processed packets.
func (c *Collector) GetNumPackets() int64 {
	return atomic.LoadInt64(&c.current)
}

// progressCounts reports file-byte progress for offline captures and packet
// counts otherwise. Live capture and the pre-open path keep packet totals.
func (c *Collector) progressCounts(curr, num int64) (int64, int64) {
	if c.inputSize > 0 && c.inputFileBytes != nil {
		return c.inputFileBytes.Load(), c.inputSize
	}
	return curr, num
}

// FreeOSMemory forces freeing memory periodically until context is cancelled.
func (c *Collector) freeOSMemory(ctx context.Context) {
	ticker := time.NewTicker(time.Duration(c.config.FreeOSMem) * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			debug.FreeOSMemory()
		case <-ctx.Done():
			// Context cancelled, terminate goroutine
			return
		}
	}
}

// ResetHeaderPrinted resets the flag that tracks whether the netcap header has been printed.
// This is useful when starting a new batch of processing or in testing scenarios.
func ResetHeaderPrinted() {
	headerPrintedLock.Lock()
	headerPrinted = false
	headerPrintedLock.Unlock()
}

// PrintConfiguration reserves the runtime for logging until collection or Stop.
func (c *Collector) PrintConfiguration() (err error) {
	c.lifecycleMu.Lock()
	defer func() {
		c.lifecycleMu.Unlock()
		if err != nil && !errors.Is(err, ErrCaptureActive) && !errors.Is(err, ErrStopped) {
			c.Stop()
		}
	}()
	if c.producing || c.initialized {
		return ErrCaptureActive
	}
	if err := c.acquireLocked(); err != nil {
		return err
	}
	// ensure the logfile handle gets opened
	if c.netcapLogFile == nil {
		if err := c.initLogging(); err != nil {
			return err
		}
	}

	var target io.Writer
	if c.config.DecoderConfig.Quiet {
		target = c.netcapLogFile
	} else {
		target = io.MultiWriter(os.Stdout, c.netcapLogFile)
	}

	cdata, err := json.MarshalIndent(c.config, " ", "  ")
	if err != nil {
		return err
	}
	// always write the entire configuration into the logfile
	_, _ = c.netcapLogFile.Write(cdata)

	// Print header only once when processing multiple files
	headerPrintedLock.Lock()
	shouldPrintHeader := !headerPrinted
	if !headerPrinted {
		headerPrinted = true
	}
	headerPrintedLock.Unlock()

	if shouldPrintHeader {
		netio.FPrintLogo(target)
	}

	if c.config.DecoderConfig.Debug && !c.config.DecoderConfig.Quiet {
		// in debug mode and when not silencing stdout via quiet mode: dump config to stdout
		target = io.MultiWriter(os.Stdout, c.netcapLogFile)
	} else {
		// default: write configuration into netcap.log
		target = c.netcapLogFile
		if !c.config.DecoderConfig.Quiet && shouldPrintHeader {
			fmt.Println() // add newline
		}
	}

	if shouldPrintHeader {
		netio.FPrintBuildInfo(target)
	}

	// print build information
	_, _ = fmt.Fprintln(target, "> PID:", os.Getpid())

	// print configuration as table
	table.Render(target, []string{"Setting", "Value"}, [][]string{
		{"Workers", strconv.Itoa(c.config.Workers)},
		{"MemBuffer", strconv.FormatBool(c.config.DecoderConfig.Buffer)},
		{"MemBufferSize", strconv.Itoa(c.config.DecoderConfig.MemBufferSize) + " bytes"},
		{"Compression", strconv.FormatBool(c.config.DecoderConfig.Compression)},
		{"PacketBuffer", strconv.Itoa(c.config.PacketBufferSize) + " packets"},
		{"PacketContext", strconv.FormatBool(c.config.DecoderConfig.AddContext)},
		{"Payloads", strconv.FormatBool(c.config.DecoderConfig.IncludePayloads)},
		{"FileStorage", c.config.DecoderConfig.FileStorage},
	})

	_, _ = fmt.Fprintln(target) // add a newline
	return nil
}

// Stop will halt packet collection and wait for all processing to finish.
func (c *Collector) Stop() {
	c.cleanup(false)
}

// forceStop will halt packet collection immediately without waiting for processing to finish.
func (c *Collector) forceStop() {
	c.cleanup(true)
}

// SetLogLevel updates the log level for all zap loggers at runtime.
// This allows enabling/disabling debug logging without restarting.
func (c *Collector) SetLogLevel(debug bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Update the config
	c.config.DecoderConfig.Debug = debug

	// Update all atomic log levels
	for _, level := range c.atomicLogLevels {
		if level != nil {
			if debug {
				level.SetLevel(zap.DebugLevel)
			} else {
				level.SetLevel(zap.InfoLevel)
			}
		}
	}

	if c.log != nil {
		if debug {
			c.log.Info("Debug logging enabled at runtime")
		} else {
			c.log.Info("Debug logging disabled at runtime")
		}
	}
}

// GetCurrentPacketCount returns the current packet count (for live statistics)
func (c *Collector) GetCurrentPacketCount() int64 {
	return atomic.LoadInt64(&c.current)
}

// GetTotalPacketCount returns the total packet count (for live statistics)
func (c *Collector) GetTotalPacketCount() int64 {
	return atomic.LoadInt64(&c.numPackets)
}

// GetPacketsPerSecond returns the current packets per second rate (for live statistics)
func (c *Collector) GetPacketsPerSecond() int64 {
	curr := atomic.LoadInt64(&c.current)
	last := atomic.LoadInt64(&c.numPacketsLast)
	return (curr - last) / int64(c.statsInterval.Seconds())
}

// GetProfilesCount returns the current number of device profiles (for live statistics)
func (c *Collector) GetProfilesCount() int {
	return packet.DeviceProfiles.Size()
}

// GetServicesCount returns the current number of services (for live statistics)
func (c *Collector) GetServicesCount() int {
	return service.Store.Size()
}
