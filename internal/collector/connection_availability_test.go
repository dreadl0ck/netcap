package collector

import (
	"context"
	"fmt"
	"math"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/dreadl0ck/netcap/internal/decoder/config"
	"github.com/dreadl0ck/netcap/internal/decoder/packet"
	"github.com/dreadl0ck/netcap/types"
	"github.com/gogo/protobuf/proto"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

func TestSnapshotWatermarkIsSeededAndMonotonic(t *testing.T) {
	c := &Collector{config: &Config{ConnectionSnapshotInterval: time.Second, DecoderConfig: &config.Config{}}}
	c.snapshots.decoder = &packet.Decoder{}
	if !c.beforeSnapshotPacket(time.Time{}, false) {
		t.Fatal("seed rejected a zero timestamp")
	}
	c.setConnectionCheckpoint("interval", time.Time{}, false, 0)
	first := c.snapshots.decoder.Checkpoint
	if first == nil || !first.HasWatermark || first.SnapshotAtNS <= 0 || first.AvailableInputPacketOrdinal == 0 {
		t.Fatalf("unset watermark checkpoint: %+v", first)
	}
	later := time.Unix(0, first.SnapshotAtNS).Add(time.Second)
	c.snapshots.ordinal = 4
	c.setConnectionCheckpoint("interval", later, false, 4)
	c.setConnectionCheckpoint("eof", time.Unix(0, 1), true, 1)
	got := c.snapshots.decoder.Checkpoint
	if !got.HasWatermark || got.SnapshotAtNS < first.SnapshotAtNS || got.SnapshotAtNS < later.UnixNano() || got.AvailableInputPacketOrdinal < 4 {
		t.Fatalf("checkpoint clock regressed: first=%+v later=%s got=%+v", first, later, got)
	}
}

func TestLiveScheduleAdmission(t *testing.T) {
	cases := []struct {
		kind     string
		interval time.Duration
		packets  uint64
		evidence bool
		devices  bool
		ok       bool
	}{
		{kind: "live", interval: time.Second, ok: true},
		{kind: "live", evidence: true, ok: true},
		{kind: "live", packets: 10, ok: false},
		{kind: "live", interval: time.Second, devices: true, ok: false},
		{kind: "file", interval: time.Second, evidence: true, ok: true},
		{kind: "file", packets: 4, ok: true},
		{kind: "", interval: time.Second, ok: false},
	}
	for _, tc := range cases {
		c := &Collector{captureKind: tc.kind, config: &Config{
			ConnectionSnapshotInterval: tc.interval,
			ConnectionSnapshotPackets:  tc.packets,
			DecoderConfig:              &config.Config{ProtocolEvidence: tc.evidence, DeviceProfileSnapshots: tc.devices, Proto: true},
		}}
		err := c.validateConnectionSchedule()
		if (err == nil) != tc.ok {
			t.Fatalf("%+v: %v", tc, err)
		}
	}
}

func scheduleRows(t *testing.T, input string, live bool, mutate func(*Config)) []*types.Connection {
	t.Helper()
	cfg := ultimateCaptureConfig(t.TempDir(), 1, 0)
	cfg.DecoderConfig.IncludeDecoders = "Connection"
	cfg.ReassembleConnections = false
	cfg.ConnectionSnapshotInterval = 2 * time.Second
	cfg.ConnectionScheduleIdle = -1
	cfg.LiveMaintenanceInterval = -1
	cfg.LiveFlushInterval = 0
	if mutate != nil {
		mutate(&cfg)
	}
	var mu sync.Mutex
	var rows []*types.Connection
	cfg.DecoderConfig.RecordObserver = func(m proto.Message) {
		row, ok := m.(*types.Connection)
		if !ok {
			return
		}
		mu.Lock()
		rows = append(rows, proto.Clone(row).(*types.Connection))
		mu.Unlock()
	}
	collector := New(cfg)
	var err error
	if live {
		err = collector.CollectLive("replay0", "", context.Background())
	} else {
		err = collector.CollectPcap(input)
	}
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func canonicalConnections(rows []*types.Connection) []*types.Connection {
	out := make([]*types.Connection, len(rows))
	for i, row := range rows {
		clone := proto.Clone(row).(*types.Connection)
		clone.RunID = ""
		out[i] = clone
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.ObservationID != b.ObservationID {
			return a.ObservationID < b.ObservationID
		}
		if a.SnapshotSequence != b.SnapshotSequence {
			return a.SnapshotSequence < b.SnapshotSequence
		}
		if a.Checkpoint == nil || b.Checkpoint == nil {
			return a.Checkpoint != nil
		}
		return a.Checkpoint.AvailableInputPacketOrdinal < b.Checkpoint.AvailableInputPacketOrdinal
	})
	return out
}

func TestLiveIntervalScheduleMatchesOfflineReplay(t *testing.T) {
	wire, input := newBookCapture(t)
	for i, seconds := range []int{0, 1, 2, 1, 8, 9} {
		wire.offset = time.Duration(seconds)*time.Second - time.Duration(i)*100*time.Microsecond
		wire.packet("192.0.2.1", "192.0.2.2", &layers.TCP{SrcPort: 10000, DstPort: 80, ACK: true, Seq: uint32(i + 1), Window: 65535}, "x", false)
	}
	offline := canonicalConnections(scheduleRows(t, input, false, nil))
	previous := openLivePackets
	openLivePackets = func(string) (livePacketReader, error) { return openCaptureReplay(input) }
	t.Cleanup(func() { openLivePackets = previous })
	live := canonicalConnections(scheduleRows(t, input, true, nil))
	if len(offline) == 0 || len(live) != len(offline) {
		t.Fatalf("offline %d live %d", len(offline), len(live))
	}
	for i := range offline {
		if !proto.Equal(offline[i], live[i]) {
			t.Fatalf("row %d\noffline %v\nlive %v", i, offline[i], live[i])
		}
		mark := offline[i].Checkpoint
		if mark == nil || !mark.HasWatermark || mark.SnapshotAtNS <= 0 || mark.AvailableInputPacketOrdinal == 0 {
			t.Fatalf("row %d missing watermark: %+v", i, mark)
		}
	}
}

type gatingReader struct {
	inner   livePacketReader
	after   int
	n       int
	paused  chan struct{}
	release chan struct{}
	held    bool
}

func (g *gatingReader) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	if !g.held && g.n >= g.after {
		g.held = true
		close(g.paused)
		<-g.release
	}
	data, ci, err := g.inner.ReadPacketData()
	if err == nil {
		g.n++
	}
	return data, ci, err
}

func (g *gatingReader) Close() error { return g.inner.Close() }

func TestLiveIntervalIdleFlush(t *testing.T) {
	wire, input := newBookCapture(t)
	for i := range 2 {
		wire.offset = time.Duration(i)*100*time.Millisecond - time.Duration(i)*100*time.Microsecond
		wire.packet("192.0.2.1", "192.0.2.2", &layers.TCP{SrcPort: 10000, DstPort: 80, ACK: true, Seq: uint32(i + 1), Window: 65535}, "x", false)
	}
	inner, err := openCaptureReplay(input)
	if err != nil {
		t.Fatal(err)
	}
	gate := &gatingReader{inner: inner, after: 2, paused: make(chan struct{}), release: make(chan struct{})}
	var once sync.Once
	release := func() { once.Do(func() { close(gate.release) }) }
	t.Cleanup(release)
	previous := openLivePackets
	openLivePackets = func(string) (livePacketReader, error) { return gate, nil }
	t.Cleanup(func() { openLivePackets = previous })
	idleSeen := make(chan *types.Connection, 1)
	cfg := ultimateCaptureConfig(t.TempDir(), 1, 0)
	cfg.DecoderConfig.IncludeDecoders = "Connection"
	cfg.ReassembleConnections = false
	cfg.ConnectionSnapshotInterval = 2 * time.Second
	cfg.ConnectionScheduleIdle = 20 * time.Millisecond
	cfg.LiveMaintenanceInterval = -1
	cfg.LiveFlushInterval = 0
	cfg.DecoderConfig.RecordObserver = func(m proto.Message) {
		row, ok := m.(*types.Connection)
		if !ok || row.Checkpoint == nil || row.Checkpoint.Reason != "idle" {
			return
		}
		select {
		case idleSeen <- proto.Clone(row).(*types.Connection):
		default:
		}
	}
	done := make(chan error, 1)
	go func() {
		done <- New(cfg).CollectLive("replay0", "", context.Background())
	}()
	select {
	case <-gate.paused:
	case <-time.After(5 * time.Second):
		t.Fatal("live replay did not pause")
	}
	var idle *types.Connection
	select {
	case idle = <-idleSeen:
	case <-time.After(2 * time.Second):
		t.Fatal("idle flush did not publish a checkpoint")
	}
	release()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("live replay did not finish")
	}
	mark := idle.Checkpoint
	if mark == nil || mark.Final || !mark.HasWatermark || mark.SnapshotAtNS <= 0 || mark.AvailableInputPacketOrdinal == 0 || mark.Reason != "idle" {
		t.Fatalf("idle checkpoint: %+v", mark)
	}
}

// A quiet link must not add rows, whether its silence or the periodic flush
// would write them, and must not hold back those of a boundary that has passed.
func TestStrictLiveScheduleKeepsOfflineBoundaries(t *testing.T) {
	const interval = 200 * time.Millisecond
	wire, input := newBookCapture(t)
	for i, at := range []time.Duration{0, 50, 60, 900, 910} {
		wire.offset = at*time.Millisecond - time.Duration(i)*100*time.Microsecond
		wire.packet("192.0.2.1", "192.0.2.2", &layers.TCP{SrcPort: 10000, DstPort: 80, ACK: true, Seq: uint32(i + 1), Window: 65535}, "x", false)
	}
	type row struct {
		Seq             uint64
		At, Packets     int64
		Reason, Subject string
	}
	run := func(live bool, seen func(row)) []row {
		var mu sync.Mutex
		var rows []row
		cfg := ultimateCaptureConfig(t.TempDir(), 1, 0)
		cfg.DecoderConfig.IncludeDecoders = "Connection"
		cfg.ReassembleConnections = false
		cfg.ConnectionSnapshotInterval, cfg.ConnectionScheduleStrict = interval, true
		cfg.LiveMaintenanceInterval, cfg.LiveFlushInterval = -1, 5*time.Millisecond
		cfg.DecoderConfig.RecordObserver = func(m proto.Message) {
			c, ok := m.(*types.Connection)
			if !ok {
				return
			}
			r := row{c.SnapshotSequence, c.Checkpoint.GetSnapshotAtNS(), c.NumPackets64, c.Checkpoint.GetReason(), c.ObservationID}
			mu.Lock()
			rows = append(rows, r)
			mu.Unlock()
			seen(r)
		}
		var err error
		if c := New(cfg); live {
			err = c.CollectLive("replay0", "", context.Background())
		} else {
			err = c.CollectPcap(input)
		}
		if err != nil {
			t.Error(err)
		}
		return rows
	}
	offline := run(false, func(row) {})

	inner, err := openCaptureReplay(input)
	if err != nil {
		t.Fatal(err)
	}
	gate := &gatingReader{inner: inner, after: 3, paused: make(chan struct{}), release: make(chan struct{})}
	previous, grace := openLivePackets, strictScheduleGrace
	openLivePackets = func(string) (livePacketReader, error) { return gate, nil }
	strictScheduleGrace = 50 * time.Millisecond
	t.Cleanup(func() { openLivePackets, strictScheduleGrace = previous, grace })
	crossed := make(chan struct{})
	go func() {
		defer close(gate.release)
		<-gate.paused
		select {
		case <-crossed:
			time.Sleep(interval) // a second boundary has nothing to add
		case <-time.After(5 * time.Second):
			t.Error("the first boundary waited for the next packet")
		}
	}()
	var once sync.Once
	live := run(true, func(r row) {
		if r.Seq == 2 {
			once.Do(func() { close(crossed) })
		}
	})
	if len(offline) < 3 || !slices.Equal(offline, live) {
		t.Fatalf("offline %+v\nlive    %+v", offline, live)
	}
}

// Followers of a live audit wait for its first commit.
func TestScheduledAuditIsCommittedOnAQuietLink(t *testing.T) {
	wire, input := newBookCapture(t)
	wire.packet("192.0.2.1", "192.0.2.2", &layers.TCP{SrcPort: 10000, DstPort: 80, ACK: true, Seq: 1, Window: 65535}, "x", false)
	inner, err := openCaptureReplay(input)
	if err != nil {
		t.Fatal(err)
	}
	gate := &gatingReader{inner: inner, paused: make(chan struct{}), release: make(chan struct{})}
	previous := openLivePackets
	openLivePackets = func(string) (livePacketReader, error) { return gate, nil }
	t.Cleanup(func() { openLivePackets = previous })
	cfg := ultimateCaptureConfig(t.TempDir(), 1, 0)
	cfg.DecoderConfig.IncludeDecoders = "Connection"
	cfg.ReassembleConnections = false
	cfg.ConnectionSnapshotInterval, cfg.ConnectionScheduleStrict = 2*time.Second, true
	cfg.LiveMaintenanceInterval, cfg.LiveFlushInterval = -1, 5*time.Millisecond
	commits := filepath.Join(cfg.DecoderConfig.Out, "Connection.ncap*.commit.json")
	done := make(chan error, 1)
	go func() { done <- New(cfg).CollectLive("replay0", "", context.Background()) }()
	<-gate.paused
	committed := false
	for range 200 {
		if found, _ := filepath.Glob(commits); len(found) > 0 {
			committed = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	close(gate.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !committed {
		t.Fatal("no commit before the first packet")
	}
}

func TestConnectionBarrierLatency(t *testing.T) {
	const packets = 4000
	wire, input := newBookCapture(t)
	for i := range packets {
		wire.offset = time.Duration(i)*20*time.Microsecond - time.Duration(i)*100*time.Microsecond
		wire.packet("192.0.2.1", "192.0.2.2", &layers.TCP{SrcPort: 10000, DstPort: 80, ACK: true, Seq: uint32(i + 1), Window: 65535}, "x", false)
	}
	var mu sync.Mutex
	var samples []time.Duration
	cfg := ultimateCaptureConfig(t.TempDir(), 4, 0)
	cfg.DecoderConfig.IncludeDecoders = "Connection"
	cfg.ReassembleConnections = false
	cfg.ConnectionSnapshotInterval = time.Millisecond
	cfg.ConnectionScheduleIdle = -1
	cfg.ConnectionBarrierLatency = func(d time.Duration) {
		mu.Lock()
		samples = append(samples, d)
		mu.Unlock()
	}
	if err := New(cfg).CollectPcap(input); err != nil {
		t.Fatal(err)
	}
	if len(samples) < 20 {
		t.Fatalf("measured %d barriers", len(samples))
	}
	sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
	index := int(math.Ceil(0.95*float64(len(samples)))) - 1
	p95 := samples[index]
	t.Logf("barriers=%d p95=%s max=%s", len(samples), p95, samples[len(samples)-1])
	if p95 >= 100*time.Millisecond {
		t.Fatalf("barrier latency p95 %s, want < 100ms", p95)
	}
}

func TestScheduledClockMonotonicInEmissionOrder(t *testing.T) {
	wire, input := newBookCapture(t)
	steps := []struct {
		sec  int
		port uint16
	}{
		{0, 10000},
		{3, 10000},
		{1, 10002},
		{4, 10000},
		{8, 10000},
	}
	for i, step := range steps {
		wire.offset = time.Duration(step.sec)*time.Second - time.Duration(i)*100*time.Microsecond
		wire.packet("192.0.2.1", "192.0.2.2", &layers.TCP{SrcPort: layers.TCPPort(step.port), DstPort: 80, ACK: true, Seq: uint32(i + 1), Window: 65535}, "x", false)
	}
	rows := scheduleRows(t, input, false, nil)
	if len(rows) < 3 {
		t.Fatalf("rows %d", len(rows))
	}
	var lastAt int64
	var lastOrdinal uint64
	for i, row := range rows {
		mark := row.Checkpoint
		if mark == nil || !mark.HasWatermark || mark.SnapshotAtNS <= 0 || mark.AvailableInputPacketOrdinal == 0 {
			t.Fatalf("row %d: %+v", i, mark)
		}
		if i > 0 && (mark.SnapshotAtNS < lastAt || mark.AvailableInputPacketOrdinal < lastOrdinal) {
			t.Fatalf("row %d regressed: at %d->%d ordinal %d->%d", i, lastAt, mark.SnapshotAtNS, lastOrdinal, mark.AvailableInputPacketOrdinal)
		}
		lastAt, lastOrdinal = mark.SnapshotAtNS, mark.AvailableInputPacketOrdinal
	}
}

func TestEndOfCaptureUsesClosingPacket(t *testing.T) {
	for _, budget := range []int64{0, 1} {
		t.Run(fmt.Sprintf("budget-%d", budget), func(t *testing.T) {
			wire, input := newBookCapture(t)
			send := func(src, dst string, sport, dport uint16, seq, ack uint32, syn, ackFlag, rst bool) {
				t.Helper()
				wire.packet(src, dst, &layers.TCP{SrcPort: layers.TCPPort(sport), DstPort: layers.TCPPort(dport), Seq: seq, Ack: ack, SYN: syn, ACK: ackFlag, RST: rst, Window: 65535}, "", false)
			}
			send("192.0.2.1", "192.0.2.2", 10000, 80, 1000, 0, true, false, false)
			send("192.0.2.2", "192.0.2.1", 80, 10000, 5000, 1001, true, true, false)
			send("192.0.2.1", "192.0.2.2", 10000, 80, 1001, 0, false, false, true)
			send("192.0.2.3", "192.0.2.4", 20000, 80, 1000, 0, true, false, false)
			send("192.0.2.4", "192.0.2.3", 80, 20000, 5000, 1001, true, true, false)
			send("192.0.2.3", "192.0.2.4", 20000, 80, 1001, 5001, false, true, false)
			send("192.0.2.3", "192.0.2.4", 20000, 80, 1002, 5001, false, true, false)
			send("192.0.2.3", "192.0.2.4", 20000, 80, 1003, 5001, false, true, false)
			send("192.0.2.3", "192.0.2.4", 20000, 80, 1004, 5001, false, true, false)
			send("192.0.2.3", "192.0.2.4", 20000, 80, 1005, 0, false, false, true)
			send("192.0.2.5", "192.0.2.6", 30000, 81, 1000, 0, true, false, false)
			send("192.0.2.6", "192.0.2.5", 81, 30000, 5000, 1001, true, true, false)
			send("192.0.2.5", "192.0.2.6", 30000, 81, 1001, 5001, false, true, false)
			rows := scheduleRows(t, input, false, func(cfg *Config) {
				cfg.ConnectionSnapshotInterval = 24 * time.Hour
				cfg.DecoderConfig.MaxAggregateStateBytes = budget
			})
			finals := map[string]uint64{}
			for _, row := range rows {
				mark := row.Checkpoint
				if mark == nil || !mark.Final {
					continue
				}
				if !mark.HasWatermark || mark.SnapshotAtNS <= 0 || mark.AvailableInputPacketOrdinal == 0 {
					t.Fatalf("final row missing watermark: %+v", mark)
				}
				finals[row.SrcIP] = mark.AvailableInputPacketOrdinal
			}
			if finals["192.0.2.1"] != 3 || finals["192.0.2.3"] != 10 || finals["192.0.2.5"] != 13 {
				t.Fatalf("availability %+v", finals)
			}
		})
	}
}

func TestEndOfCapturePacketTimeFollowsLoweredOrdinal(t *testing.T) {
	wire, input := newBookCapture(t)
	send := func(src, dst string, sport, dport uint16, seq, ack uint32, syn, ackFlag, rst bool, payload string) {
		t.Helper()
		wire.packet(src, dst, &layers.TCP{SrcPort: layers.TCPPort(sport), DstPort: layers.TCPPort(dport), Seq: seq, Ack: ack, SYN: syn, ACK: ackFlag, RST: rst, Window: 65535}, payload, false)
	}
	send("192.0.2.1", "192.0.2.2", 10000, 80, 1000, 0, true, false, false, "")
	send("192.0.2.2", "192.0.2.1", 80, 10000, 5000, 1001, true, true, false, "")
	send("192.0.2.1", "192.0.2.2", 10000, 80, 1001, 0, false, false, true, "")
	send("192.0.2.5", "192.0.2.6", 30000, 81, 1000, 0, true, false, false, "")
	send("192.0.2.6", "192.0.2.5", 81, 30000, 5000, 1001, true, true, false, "")
	send("192.0.2.5", "192.0.2.6", 30000, 81, 1001, 5001, false, true, false, "x")
	stamps := pcapTimestamps(t, input)
	rows := scheduleRows(t, input, false, func(cfg *Config) {
		cfg.ConnectionSnapshotInterval = 24 * time.Hour
		cfg.DecoderConfig.ConnTimeOut = time.Hour
	})
	final := map[string]*types.Connection{}
	for _, row := range rows {
		if row.Checkpoint != nil && row.Checkpoint.Final {
			final[row.SrcIP] = row
		}
	}
	closed, open := final["192.0.2.1"], final["192.0.2.5"]
	if closed == nil || open == nil {
		t.Fatalf("missing final rows: %+v", final)
	}
	if closed.Checkpoint.AvailableInputPacketOrdinal != 3 || open.Checkpoint.AvailableInputPacketOrdinal != 6 {
		t.Fatalf("ordinals closed=%d open=%d", closed.Checkpoint.AvailableInputPacketOrdinal, open.Checkpoint.AvailableInputPacketOrdinal)
	}
	if closed.AvailablePacketNS != stamps[2] || open.AvailablePacketNS != stamps[5] || closed.AvailablePacketNS == open.AvailablePacketNS {
		t.Fatalf("packet times closed=%d open=%d stamps=%v", closed.AvailablePacketNS, open.AvailablePacketNS, stamps)
	}
}

func TestEndOfCaptureOpenConnectionUsesFinalOrdinal(t *testing.T) {
	wire, input := newBookCapture(t)
	send := func(src, dst string, sport, dport uint16, seq, ack uint32, syn, ackFlag bool) {
		t.Helper()
		wire.packet(src, dst, &layers.TCP{SrcPort: layers.TCPPort(sport), DstPort: layers.TCPPort(dport), Seq: seq, Ack: ack, SYN: syn, ACK: ackFlag, Window: 65535}, "x", false)
	}
	send("192.0.2.1", "192.0.2.2", 10000, 80, 1000, 0, true, false)
	send("192.0.2.2", "192.0.2.1", 80, 10000, 5000, 1001, true, true)
	send("192.0.2.1", "192.0.2.2", 10000, 80, 1001, 5001, false, true)
	rows := scheduleRows(t, input, false, func(cfg *Config) {
		cfg.ConnectionSnapshotInterval = 24 * time.Hour
		cfg.DecoderConfig.ConnTimeOut = time.Hour
	})
	var got uint64
	var final bool
	for _, row := range rows {
		if row.Checkpoint != nil && row.Checkpoint.Final {
			got, final = row.Checkpoint.AvailableInputPacketOrdinal, row.Checkpoint.Final
		}
	}
	if !final || got != 3 {
		t.Fatalf("open connection availability %d final %v", got, final)
	}
}

func TestEndOfCaptureTimeoutUsesLastPacket(t *testing.T) {
	wire, input := newBookCapture(t)
	wire.offset = -0
	wire.packet("192.0.2.1", "192.0.2.2", &layers.TCP{SrcPort: 10000, DstPort: 80, SYN: true, Seq: 1000, Window: 65535}, "", false)
	wire.offset = -100 * time.Microsecond
	wire.packet("192.0.2.3", "192.0.2.4", &layers.TCP{SrcPort: 20000, DstPort: 80, SYN: true, Seq: 1000, Window: 65535}, "", false)
	wire.offset = 3*time.Second - 200*time.Microsecond
	wire.packet("192.0.2.3", "192.0.2.4", &layers.TCP{SrcPort: 20000, DstPort: 80, ACK: true, Seq: 1001, Ack: 1, Window: 65535}, "x", false)
	rows := scheduleRows(t, input, false, func(cfg *Config) {
		cfg.ConnectionSnapshotInterval = 24 * time.Hour
		cfg.DecoderConfig.ConnTimeOut = 2 * time.Second
	})
	got := map[string]uint64{}
	for _, row := range rows {
		if row.Checkpoint != nil && row.Checkpoint.Final {
			got[row.SrcIP] = row.Checkpoint.AvailableInputPacketOrdinal
			if !row.Checkpoint.Final {
				t.Fatalf("final cleared: %+v", row.Checkpoint)
			}
		}
	}
	if got["192.0.2.1"] != 1 || got["192.0.2.3"] != 3 {
		t.Fatalf("timeout availability %+v", got)
	}
}

// observationAvailability is the last non-final snapshot and the final row for src.
func observationAvailability(t *testing.T, rows []*types.Connection, src string) (prior, final *types.Connection) {
	t.Helper()
	var lastOrd uint64
	var lastNS int64
	seen := false
	for _, row := range rows {
		if row.SrcIP != src || row.Checkpoint == nil {
			continue
		}
		mark := row.Checkpoint
		if seen && (mark.AvailableInputPacketOrdinal < lastOrd || row.AvailablePacketNS < lastNS) {
			t.Fatalf("%s availability regressed: ordinal %d->%d time %d->%d", src, lastOrd, mark.AvailableInputPacketOrdinal, lastNS, row.AvailablePacketNS)
		}
		lastOrd, lastNS, seen = mark.AvailableInputPacketOrdinal, row.AvailablePacketNS, true
		if mark.Final {
			final = row
			continue
		}
		if prior == nil || mark.AvailableInputPacketOrdinal >= prior.Checkpoint.AvailableInputPacketOrdinal {
			prior = row
		}
	}
	return prior, final
}

func TestFinalCheckpointFollowsIntervalSnapshot(t *testing.T) {
	for _, budget := range []int64{0, 1} {
		t.Run(fmt.Sprintf("budget-%d", budget), func(t *testing.T) {
			for _, mode := range []string{"reset", "timeout"} {
				t.Run(mode, func(t *testing.T) {
					wire, input := newBookCapture(t)
					send := func(src, dst string, sport uint16, syn, ack, rst bool, at time.Duration) {
						t.Helper()
						wire.offset = at - time.Duration(wire.n)*100*time.Microsecond
						wire.packet(src, dst, &layers.TCP{SrcPort: layers.TCPPort(sport), DstPort: 80, SYN: syn, ACK: ack, RST: rst, Seq: 1000, Window: 65535}, "", false)
					}
					send("192.0.2.1", "192.0.2.2", 10000, true, false, false, 0)
					if mode == "reset" {
						send("192.0.2.1", "192.0.2.2", 10000, false, false, true, 100*time.Millisecond)
					} else {
						send("192.0.2.1", "192.0.2.2", 10000, false, true, false, 100*time.Millisecond)
					}
					// Another flow reveals the 2s boundary after this connection's last packet.
					send("192.0.2.3", "192.0.2.4", 20000, true, false, false, 2500*time.Millisecond)
					if mode == "timeout" {
						send("192.0.2.3", "192.0.2.4", 20000, false, true, false, 5*time.Second)
					}
					stamps := pcapTimestamps(t, input)
					rows := scheduleRows(t, input, false, func(cfg *Config) {
						cfg.DecoderConfig.MaxAggregateStateBytes = budget
						if mode == "timeout" {
							cfg.DecoderConfig.ConnTimeOut = 2 * time.Second
						}
					})
					prior, final := observationAvailability(t, rows, "192.0.2.1")
					if prior == nil || prior.Checkpoint == nil || prior.Checkpoint.Reason != "interval" || final == nil || final.Checkpoint == nil || !final.Checkpoint.Final {
						t.Fatalf("prior %+v final %+v", prior, final)
					}
					intervalOrd := prior.Checkpoint.AvailableInputPacketOrdinal
					if intervalOrd < 3 {
						t.Fatalf("interval ordinal %d did not pass the connection's own packets", intervalOrd)
					}
					if final.Checkpoint.AvailableInputPacketOrdinal != intervalOrd || final.AvailablePacketNS != prior.AvailablePacketNS {
						t.Fatalf("final ordinal %d time %d, interval ordinal %d time %d", final.Checkpoint.AvailableInputPacketOrdinal, final.AvailablePacketNS, intervalOrd, prior.AvailablePacketNS)
					}
					if final.AvailablePacketNS != stamps[intervalOrd-1] {
						t.Fatalf("final time %d, stamp of ordinal %d is %d", final.AvailablePacketNS, intervalOrd, stamps[intervalOrd-1])
					}
				})
			}
		})
	}
}

func TestClosingOrdinalWithoutLaterSnapshot(t *testing.T) {
	t.Run("before-next-tick", func(t *testing.T) {
		wire, input := newBookCapture(t)
		send := func(src, dst string, sport uint16, syn, ack, rst bool, at time.Duration) {
			t.Helper()
			wire.offset = at - time.Duration(wire.n)*100*time.Microsecond
			wire.packet(src, dst, &layers.TCP{SrcPort: layers.TCPPort(sport), DstPort: 80, SYN: syn, ACK: ack, RST: rst, Seq: 1000, Window: 65535}, "", false)
		}
		send("192.0.2.1", "192.0.2.2", 10000, true, false, false, 0)
		send("192.0.2.1", "192.0.2.2", 10000, false, true, false, 100*time.Millisecond)
		send("192.0.2.3", "192.0.2.4", 20000, true, false, false, 2500*time.Millisecond)
		// Reset after the interval row, still before the next 2s tick, then one later packet.
		send("192.0.2.1", "192.0.2.2", 10000, false, false, true, 3*time.Second)
		send("192.0.2.3", "192.0.2.4", 20000, false, true, false, 3200*time.Millisecond)
		stamps := pcapTimestamps(t, input)
		rows := scheduleRows(t, input, false, nil)
		prior, final := observationAvailability(t, rows, "192.0.2.1")
		if prior == nil || prior.Checkpoint == nil || prior.Checkpoint.Reason != "interval" || final == nil || final.Checkpoint == nil {
			t.Fatalf("prior %+v final %+v", prior, final)
		}
		if final.Checkpoint.AvailableInputPacketOrdinal != 4 || final.AvailablePacketNS != stamps[3] {
			t.Fatalf("closing availability ordinal %d time %d, want 4 / %d (interval %d, eof would be later)", final.Checkpoint.AvailableInputPacketOrdinal, final.AvailablePacketNS, stamps[3], prior.Checkpoint.AvailableInputPacketOrdinal)
		}
		if final.Checkpoint.AvailableInputPacketOrdinal < prior.Checkpoint.AvailableInputPacketOrdinal || final.AvailablePacketNS < prior.AvailablePacketNS {
			t.Fatalf("final regressed behind interval %+v", prior.Checkpoint)
		}
	})
	t.Run("eoc-only", func(t *testing.T) {
		wire, input := newBookCapture(t)
		send := func(src, dst string, sport uint16, syn, ack, rst bool) {
			t.Helper()
			wire.packet(src, dst, &layers.TCP{SrcPort: layers.TCPPort(sport), DstPort: 80, SYN: syn, ACK: ack, RST: rst, Seq: 1000, Window: 65535}, "", false)
		}
		send("192.0.2.1", "192.0.2.2", 10000, true, false, false)
		send("192.0.2.1", "192.0.2.2", 10000, false, false, true)
		send("192.0.2.3", "192.0.2.4", 20000, true, false, false)
		stamps := pcapTimestamps(t, input)
		rows := scheduleRows(t, input, false, func(cfg *Config) {
			cfg.ConnectionSnapshotInterval = 24 * time.Hour
		})
		_, final := observationAvailability(t, rows, "192.0.2.1")
		if final == nil || final.Checkpoint == nil || final.Checkpoint.AvailableInputPacketOrdinal != 2 || final.AvailablePacketNS != stamps[1] {
			t.Fatalf("eoc availability %+v want ordinal 2 time %d", final, stamps[1])
		}
	})
}
