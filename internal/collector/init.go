package collector

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/dreadl0ck/netcap/internal/aggregate"
	"github.com/dreadl0ck/netcap/internal/encoder"
	"github.com/dreadl0ck/netcap/internal/label/manager"

	"github.com/gogo/protobuf/proto"
	"github.com/prometheus/client_golang/prometheus"
	"go.uber.org/zap"

	decoderconfig "github.com/dreadl0ck/netcap/internal/decoder/config"
	"github.com/dreadl0ck/netcap/internal/decoder/core"
	"github.com/dreadl0ck/netcap/internal/decoder/packet"
	"github.com/dreadl0ck/netcap/internal/decoder/stream"
	"github.com/dreadl0ck/netcap/internal/decoder/stream/exploit"
	"github.com/dreadl0ck/netcap/internal/decoder/stream/file"
	httpstream "github.com/dreadl0ck/netcap/internal/decoder/stream/http"
	"github.com/dreadl0ck/netcap/internal/decoder/stream/secret"
	"github.com/dreadl0ck/netcap/internal/decoder/stream/service"
	"github.com/dreadl0ck/netcap/internal/decoder/stream/software"
	"github.com/dreadl0ck/netcap/internal/decoder/stream/tcp"
	streamutils "github.com/dreadl0ck/netcap/internal/decoder/stream/utils"
	"github.com/dreadl0ck/netcap/internal/decoder/stream/vulnerability"
	decoderutils "github.com/dreadl0ck/netcap/internal/decoder/utils"
	"github.com/dreadl0ck/netcap/internal/deviceprofile"
	"github.com/dreadl0ck/netcap/internal/dnscontext"
	"github.com/dreadl0ck/netcap/internal/dpi"
	"github.com/dreadl0ck/netcap/internal/exchange"
	"github.com/dreadl0ck/netcap/internal/netio"
	"github.com/dreadl0ck/netcap/internal/reassembly"
	"github.com/dreadl0ck/netcap/internal/resolvers"
	"github.com/dreadl0ck/netcap/internal/tlsdecrypt"
	"github.com/dreadl0ck/netcap/internal/torobserve"
	"github.com/dreadl0ck/netcap/types"
)

var (
	errAborted        = errors.New("operation aborted by user")
	errNotInteractive = errors.New("cannot prompt for overwrite")
)

// Init sets up the collector and starts the configured number of workers
// must be called prior to usage of the collector instance.
func (c *Collector) Init() (err error) {
	return c.initialize(false)
}

func (c *Collector) initialize(producer bool) (err error) {
	c.lifecycleMu.Lock()
	if err := c.acquireLocked(); err != nil {
		c.lifecycleMu.Unlock()
		return err
	}
	defer func() {
		rollback := err != nil && !c.producing
		if rollback {
			c.lifecycleStopped = true
		}
		c.lifecycleMu.Unlock()
		// Producers must unregister before cleanup can join them.
		if rollback {
			c.cleanup(true)
			err = errors.Join(err, c.captureEvidenceError, c.artifactAnalysisError)
		}
	}()
	if c.initialized {
		return nil
	}
	if c.producing && !producer {
		return ErrCaptureActive
	}
	if err := c.validateConnectionSchedule(); err != nil {
		return err
	}
	if err := c.validateObservationProfile(); err != nil {
		return err
	}
	if _, err := decoderutils.SelectDecoders([]string(nil), c.config.DecoderConfig.IncludeDecoders, c.config.DecoderConfig.ExcludeDecoders, func(name string) string { return name }, packet.ErrInvalidDecoder); err != nil {
		return fmt.Errorf("decoder selection: %w", err)
	}
	if path := c.config.DecoderConfig.LinkProfilesPath; path != "" {
		c.linkProfiles, err = deviceprofile.Load(path)
		if err != nil {
			return fmt.Errorf("link profiles: %w", err)
		}
	}
	c.outputReplacement, err = c.prepareOutputReplacement()
	if err != nil {
		return err
	}
	if c.config.DecoderConfig.MaxRetainedTCPBytes < 0 {
		return fmt.Errorf("max-retained-tcp-bytes cannot be negative")
	}
	if c.config.DecoderConfig.MaxAggregateStateBytes < 0 {
		return fmt.Errorf("max-aggregate-state-bytes cannot be negative")
	}
	captured := c.captureKind == "file" || c.captureKind == "live"
	if c.config.DecoderConfig.LocalReassemblyPageLoss && (!captured || c.config.DecoderConfig.IncrementalHTTP || c.config.DecoderConfig.MaxRetainedReassemblyBytes <= 0) {
		return fmt.Errorf("local TCP page loss requires offline or live capture with a positive page budget and incremental HTTP disabled")
	}
	if c.config.DecoderConfig.LocalRetainedPayloadLoss && (!captured || c.config.DecoderConfig.IncrementalHTTP || c.config.DecoderConfig.MaxRetainedTCPBytes <= 0) {
		return fmt.Errorf("local TCP payload loss requires offline or live capture with a positive payload budget and incremental HTTP disabled")
	}
	if c.config.DecoderConfig.LocalCompletionStateLoss && (c.captureKind != "file" || c.config.DecoderConfig.IncrementalHTTP || c.config.DecoderConfig.MaxRetainedTCPStateBytes <= 0) {
		return fmt.Errorf("local TCP completion state loss requires offline capture with a positive state budget and incremental HTTP disabled")
	}
	// Offline reads flush on every capture-time snapshot; bound the per-flush sync and
	// commit marker replace by wall-clock time. Live capture keeps publishing every flush.
	if c.captureKind == "file" {
		netio.SetCommitInterval(time.Second)
	} else {
		netio.SetCommitInterval(0)
	}
	c.contextLocked()
	c.streamStateBudget, err = core.NewStateBudget(c.config.DecoderConfig.MaxRetainedTCPStateBytes, c.runCancel)
	if err != nil {
		return err
	}
	if !c.config.DecoderConfig.IncrementalHTTP && c.config.DecoderConfig.MaxRetainedTCPStateBytes == 0 {
		c.streamStateBudget = nil
	}
	if c.config.DecoderConfig.LocalReassemblyPageLoss {
		c.reassemblyPageBudget, err = reassembly.NewLocalPageBudget(c.config.DecoderConfig.MaxRetainedReassemblyBytes)
	} else {
		c.reassemblyPageBudget, err = reassembly.NewPageBudget(c.config.DecoderConfig.MaxRetainedReassemblyBytes, c.runCancel)
	}
	if err != nil {
		return err
	}
	dc := c.config.DecoderConfig
	options := reassembly.TCPSimpleFSMOptions{SupportMissingEstablishment: dc.AllowMissingInit}
	c.tcpFactory, err = tcp.NewFactory(options, c.streamStateBudget, c.runCancel, dc.MaxRetainedTCPBytes, dc.LocalRetainedPayloadLoss)
	if err != nil {
		return err
	}
	// set configuration for decoder pkgs
	if c.captureKind != "file" || c.config.DecoderConfig.TLSSecrets == nil {
		c.config.DecoderConfig.TLSSecrets = tlsdecrypt.NewSecrets()
	}
	c.config.DecoderConfig.PerfTracker = c.perfTracker
	c.config.DecoderConfig.ExchangeRun = nil
	if c.config.DecoderConfig.HTTPExchangeIDs {
		c.config.DecoderConfig.ExchangeRun = exchange.New("capture-http")
	}
	// Snapshot schedules record capture chronology even without HTTP exchange IDs.
	c.config.DecoderConfig.ConnectionRun = nil
	if c.config.DecoderConfig.ExchangeRun == nil && (c.config.ConnectionSnapshotInterval > 0 || c.config.ConnectionSnapshotPackets > 0) {
		c.config.DecoderConfig.ConnectionRun = exchange.New("capture-connection")
	}
	c.config.DecoderConfig.TorCertificates = new(torobserve.Index)
	previousPacket := packet.SetConfig(dc)
	previousEnricher, previousDNS, previousDebug := streamutils.DeviceEnricher, packet.LocalDNS, stream.Debug
	decoderconfig.LockInstance()
	previous := decoderconfig.Instance
	decoderconfig.Instance = dc
	decoderconfig.UnlockInstance()
	c.restoreDecoders = func() {
		decoderconfig.LockInstance()
		decoderconfig.Instance = previous
		decoderconfig.UnlockInstance()
		packet.SetConfig(previousPacket)
		streamutils.DeviceEnricher, packet.LocalDNS, stream.Debug = previousEnricher, previousDNS, previousDebug
	}

	// Wire up device enrichment callback for network discovery protocols
	streamutils.DeviceEnricher = func(ip string, hostnames, deviceTypes, roles []string, os string) {
		c.analysisMu.Lock()
		if bound, ok := c.ipScopes[ip]; ok && !bound.Ambiguous && c.hostIdentity != nil {
			c.hostIdentity.Discover(bound.Key, ip, hostnames)
		}
		c.analysisMu.Unlock()
		if dp := packet.DeviceProfiles.FindByIP(ip); dp != nil {
			dp.EnrichFromDiscovery(hostnames, deviceTypes, roles, os)
		}
	}

	stream.Debug = c.config.DecoderConfig.Debug
	if c.config.Labels != "" {
		lm := manager.NewLabelManager(false, false, false, c.config.Scatter, c.config.ScatterDuration)
		// Set Debug before Init so verbose logging during mapping load is honored.
		lm.Debug = c.config.DecoderConfig.Debug
		lm.Init(c.config.Labels)
		c.config.DecoderConfig.LabelManager = lm
	}

	// init logfile if necessary
	if c.netcapLogFile == nil {
		err = c.initLogging()
		if err != nil {
			return err
		}
	}

	// Log signal handling status after logger is initialized
	if c.config.NoSignalHandling {
		c.log.Info("signal handling disabled (NoSignalHandling=true) - parent process will handle signals")
	}

	// create full output directory path if set
	if c.config.DecoderConfig.Out != "" {
		err = os.MkdirAll(c.config.DecoderConfig.Out, c.config.OutDirPermission)
		if err != nil {
			return err
		}
	}

	// Reset in-memory aggregates before choosing the new capture's storage backend.
	c.config.DecoderConfig.AggregateStore = nil
	c.config.DecoderConfig.ProtocolRecordAccepted = nil
	resetDecoderCaches()
	var scratchDir string
	if c.config.DecoderConfig.MaxAggregateStateBytes > 0 || c.config.DecoderConfig.ProtocolEvidence {
		scratchDir, err = aggregateScratchDirectory(c.config.DecoderConfig.AggregateScratchDir)
		if err != nil {
			return err
		}
	}
	if c.config.DecoderConfig.MaxAggregateStateBytes > 0 {
		c.config.DecoderConfig.AggregateStore, err = aggregate.Open(scratchDir, c.config.DecoderConfig.MaxAggregateStateBytes, c.runCancel)
		if err != nil {
			return err
		}
		defer func() {
			if err != nil {
				err = errors.Join(err, c.config.DecoderConfig.AggregateStore.Close())
				c.config.DecoderConfig.AggregateStore = nil
			}
		}()
	}
	if c.config.DecoderConfig.ProtocolEvidence {
		c.snapshots.protocolCounts, err = aggregate.Open(scratchDir, 8<<20, c.runCancel)
		if err != nil {
			return err
		}
		state := c.snapshots.protocolCounts
		c.config.DecoderConfig.ProtocolRecordAccepted = func(m proto.Message) { countProtocolRecord(state, m) }
		defer func() {
			if err != nil {
				err = errors.Join(err, state.Close())
				c.snapshots.protocolCounts = nil
			}
		}()
	}
	if err := file.StartAnalysis(c.config.DecoderConfig.Out, ""); err != nil {
		return fmt.Errorf("artifact analysis admission: %w", err)
	}
	c.artifactAnalysisStarted.Store(true)
	if c.config.DPI {
		c.printlnStdOut("initializing dpi libs")
		dpi.InitWithConfig(c.config.DPIModules, dpi.RuntimeConfig{Workers: c.config.DPIWorkers})
	}

	// initialize resolvers
	resolvers.SetPerfTracker(c.perfTracker)
	resolvers.Init(c.config.ResolverConfig, c.config.DecoderConfig.Quiet)

	// print database load confirmation in debug mode
	if c.config.DecoderConfig.Debug {
		c.printlnStdOut("loaded netcap databases from", resolvers.DataBaseFolderPath)
	}

	packet.LocalDNS = c.config.ResolverConfig.LocalDNS

	c.printStdOut("initializing decoders... ")
	if err = c.initNetworkDetection(); err != nil {
		return fmt.Errorf("network detection: %w", err)
	}
	numerical := c.config.DecoderConfig != nil && c.config.DecoderConfig.ObservationProfile == packet.ProfileNumerical
	if c.config.DNSResolutionContext || numerical {
		c.dnsContext = dnscontext.New()
	} else {
		c.dnsContext = nil
	}
	packet.SetDNSContextTracker(c.dnsContext)
	v09 := c.config.DecoderConfig != nil && c.config.DecoderConfig.ConnectionV09Context
	packet.SetV09Context(v09)
	if err = c.openMLFeatures(); err != nil {
		return err
	}
	c.netcapLog.Println("initializing decoders... ")

	if c.config.DecoderConfig.ExportMetrics {
		for i, m := range types.Metrics {
			err = prometheus.Register(m)
			if err != nil {
				return fmt.Errorf("register decoder metrics %d: %w", i, err)
			}
			c.registeredMetrics = append(c.registeredMetrics, m)
		}
	}

	encoder.SetConfig(&encoder.Config{
		//MinMax: true,
		ZScore: true,
		//NormalizeCategoricals: true,
	})

	var (
		start = time.Now()
		wg    sync.WaitGroup
	)

	c.config.DecoderConfig.InitFailures = &decoderconfig.DecoderInitFailures{}
	wg.Add(4)
	var initErrors [4]error
	abstractReady := make(chan struct{})

	go func() {
		// initialize decoders
		c.goPacketDecoders, initErrors[0] = packet.InitGoPacketDecoders(c.config.DecoderConfig)
		wg.Done()
	}()

	go func() {
		c.packetDecoders, initErrors[1] = packet.InitPacketDecoders(c.config.DecoderConfig)
		wg.Done()
	}()

	go func() {
		// Stream post-init hooks consume abstract-decoder loggers and enrichment.
		<-abstractReady
		c.streamDecoders, initErrors[2] = stream.InitDecoders(c.config.DecoderConfig)
		wg.Done()
	}()

	go func() {
		c.abstractDecoders, initErrors[3] = stream.InitAbstractDecoders(c.config.DecoderConfig)
		close(abstractReady)
		wg.Done()
	}()

	// set pointer of collectors atomic counter map in decoder pkg
	decoderutils.SetErrorMap(c.errorMap)

	// create pcap files for packets
	// with unknown protocols or errors while decoding
	unknownErr := c.createUnknownPcap()

	// create error pcap file for packets that had an error during processing
	packetErrorsErr := c.createErrorsPcap()

	// start routine to force releasing memory back to the OS in a fixed interval
	// this is meant for diagnostic purposes and should not be used in production
	if c.config.FreeOSMem != 0 {
		fmt.Println("will free the OS memory every", c.config.FreeOSMem, "minutes")
		c.backgroundWG.Add(1)
		go func() {
			defer c.backgroundWG.Done()
			c.freeOSMemory(c.runCtx)
		}()
	}

	// wait for decoder init to finish
	wg.Wait()
	if err = errors.Join(append(initErrors[:], unknownErr, packetErrorsErr)...); err != nil {
		return fmt.Errorf("initialize decoders: %w", err)
	}
	if err = c.bindConnectionSchedule(); err != nil {
		return err
	}
	if err = c.persistServiceSignatures(); err != nil {
		return fmt.Errorf("record service signature inventory: %w", err)
	}
	c.log.Info("initialized decoders",
		zap.Int("packetDecoders", len(c.packetDecoders)),
		zap.Int("streamDecoders", len(c.streamDecoders)),
		zap.Int("goPacketDecoders", len(c.goPacketDecoders)),
		zap.Int("abstractDecoders", len(c.abstractDecoders)),
	)

	// Wrap decoders with filtering/rules if configured
	c.WrapWritersWithFiltering()
	c.initIndustrial()

	c.buildProgressString()
	c.printlnStdOut("done in", time.Since(start))
	if err := c.initFlowExports(); err != nil {
		return err
	}
	if err := c.initCaptureEvidence(); err != nil {
		return err
	}
	runID := ""
	if c.captureEvidence != nil {
		runID = c.captureEvidence.RunID()
	}
	file.BindAnalysisRunID(runID)
	c.initWorkers()
	c.log.Info("spawned workers", zap.Int("total", c.config.Workers))
	c.initialized = true
	if !c.config.NoSignalHandling {
		c.handleSignals()
	}

	return nil
}

func resetDecoderCaches() {
	packet.ResetConnections()
	packet.ResetHosts()
	packet.ResetDeviceProfiles()
	service.ResetStore()
	service.ResetProbeEnums()
	httpstream.ResetHTTPStore()
	streamutils.ResetStats()
	software.ResetCaches()
	secret.ResetSecretStore()
	vulnerability.ResetVulnStore()
	exploit.ResetExploitStore()
}

func (c *Collector) releaseDecoders() {
	for _, metric := range c.registeredMetrics {
		prometheus.Unregister(metric)
	}
	c.registeredMetrics = nil
	if c.restoreDecoders != nil {
		defer c.restoreDecoders()
		c.restoreDecoders = nil
	}
	if c.config.ReleaseCaches && c.initialized {
		resetDecoderCaches()
		if c.config.DPI && dpi.HasDPISupport() {
			dpi.Reset(c.config.DPIModules)
		}
	}
}

// aggregateScratchDirectory returns the directory for private aggregate SQLite
// files. An empty configured path selects the process temporary directory so
// spill traffic stays off the capture output volume.
func aggregateScratchDirectory(configured string) (string, error) {
	dir := configured
	if dir == "" {
		dir = os.TempDir()
	}
	absolute, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("aggregate scratch directory: %w", err)
	}
	if err = os.MkdirAll(absolute, 0o700); err != nil {
		return "", fmt.Errorf("create aggregate scratch directory: %w", err)
	}
	return absolute, nil
}
