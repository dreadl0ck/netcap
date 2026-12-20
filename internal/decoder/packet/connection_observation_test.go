package packet

import (
	"net"
	"slices"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/dreadl0ck/netcap/internal/aggregate"
	"github.com/dreadl0ck/netcap/types"
)

const obsClient, obsServer = "10.0.0.5", "198.51.100.7"

func obsC2S(seq, ackn uint32, payload []byte) helloSegment {
	return helloSegment{src: obsClient, dst: obsServer, sport: 50000, dport: 443, seq: seq, ackn: ackn, payload: payload}
}

func obsS2C(seq, ackn uint32, payload []byte) helloSegment {
	return helloSegment{src: obsServer, dst: obsClient, sport: 443, dport: 50000, seq: seq, ackn: ackn, payload: payload}
}

var serverHello = []byte{0x16, 3, 3, 0, 4, 2, 0, 0, 0}

func ms(n int64) int64 { return n * int64(time.Millisecond) }

func onlyRecord(t *testing.T, records []*types.Connection) *types.Connection {
	t.Helper()
	if len(records) != 1 {
		t.Fatalf("want one record, got %d", len(records))
	}
	if records[0].Lifecycle == nil || records[0].Timing == nil || records[0].Activity == nil {
		t.Fatalf("missing observation evidence: %v", records[0])
	}
	return records[0]
}

func TestConnectionLifecycleTimingAndProductiveDuration(t *testing.T) {
	connectionConcurrencySetup(t)
	hello := clientHelloRecord(t, "timing.example")
	syn := obsC2S(100, 0, nil)
	syn.syn = true
	synack := obsS2C(900, 101, nil)
	synack.syn, synack.ack = true, true
	clientFIN := obsC2S(101+uint32(len(hello)), 901+uint32(len(serverHello)), nil)
	clientFIN.fin = true
	serverFIN := obsS2C(901+uint32(len(serverHello)), 102+uint32(len(hello)), nil)
	serverFIN.fin = true
	packets := helloSegmentPackets(t, []helloSegment{
		syn, synack, obsC2S(101, 901, nil), // t0..t2
		obsC2S(101, 901, hello),                          // t3
		obsS2C(901, 101+uint32(len(hello)), serverHello), // t4
		clientFIN, serverFIN, // t5, t6
		obsC2S(102+uint32(len(hello)), 902+uint32(len(serverHello)), nil), // t7, after both FINs
	})
	storeModes(t, func(t *testing.T, store *aggregate.Store) {
		c := onlyRecord(t, runConnections(t, packets, store))
		l, tm, a := c.Lifecycle, c.Timing, c.Activity
		if c.SrcIP != obsClient || l.DirectionSource != directionSYN || l.DirectionChanges != 0 || !c.TCPInitiatorObserved {
			t.Fatalf("direction %s %s %d", c.SrcIP, l.DirectionSource, l.DirectionChanges)
		}
		if !l.SYNObserved || !l.SYNACKObserved || !l.HandshakeACKObserved || !l.HandshakeComplete || l.Midstream || !l.ClientFIN || !l.ServerFIN {
			t.Fatalf("lifecycle %+v", l)
		}
		for name, got := range map[string][2]any{
			"syn":      {tm.SYNToSYNACK, tm.SYNToSYNACKNS},
			"ack":      {tm.SYNACKToACK, tm.SYNACKToACKNS},
			"hello":    {tm.ClientHelloToServerHello, tm.ClientHelloToServerHelloNS},
			"response": {tm.FirstPayloadToResponse, tm.FirstPayloadToResponseNS},
			"idle":     {tm.MaxIdle, tm.MaxIdleNS},
		} {
			if got[0] != timingMeasured || got[1] != ms(1) {
				t.Errorf("%s: %v", name, got)
			}
		}
		if c.Duration != ms(7) || a.ProductiveDurationNS != ms(6) || a.ProductiveDurationDefinition != productiveDefinition || a.TerminationReason != "fin" {
			t.Fatalf("duration %d productive %d %s", c.Duration, a.ProductiveDurationNS, a.TerminationReason)
		}
		if c.TlsHandshakeNanos != ms(1) || c.ClientHelloTimestamp == 0 || c.ServerHelloTimestamp == 0 {
			t.Fatalf("handshake timing %d %d %d", c.TlsHandshakeNanos, c.ClientHelloTimestamp, c.ServerHelloTimestamp)
		}
		if !a.HasClientPayload || !a.HasServerPayload || a.FirstClientPayloadNS != packets[3].Metadata().Timestamp.UnixNano() || l.SequenceRegressions != 0 || l.SequenceGapBytes != 0 {
			t.Fatalf("activity %+v lifecycle %+v", a, l)
		}
	})
}

// A capture that starts with the SYN-ACK still names the client as SrcIP and
// says which packet decided it.
func TestConnectionReplyFirstAndLateSYN(t *testing.T) {
	connectionConcurrencySetup(t)
	syn := obsC2S(100, 0, nil)
	syn.syn = true
	synack := obsS2C(900, 101, nil)
	synack.syn, synack.ack = true, true
	timed := helloSegmentPackets(t, []helloSegment{syn, synack, obsC2S(101, 901, nil), obsC2S(101, 901, []byte("GET"))})

	storeModes(t, func(t *testing.T, store *aggregate.Store) {
		c := onlyRecord(t, runConnections(t, timed[1:], store))
		l := c.Lifecycle
		if c.SrcIP != obsClient || l.DirectionSource != directionSYNACK || l.DirectionChanges != 1 || l.Midstream || l.SYNObserved {
			t.Fatalf("reply-first: %s %+v", c.SrcIP, l)
		}
		if c.Timing.SYNToSYNACK != timingMidstream || c.Timing.SYNACKToACK != timingMeasured || c.Timing.FirstPayloadToResponse != timingMissingPeer {
			t.Fatalf("reply-first timing %+v", c.Timing)
		}
		if c.PacketsClientToServer != 2 || c.PacketsServerToClient != 1 {
			t.Fatalf("packets %d/%d", c.PacketsClientToServer, c.PacketsServerToClient)
		}
	})
	late := []gopacket.Packet{timed[1], timed[0], timed[2], timed[3]}
	storeModes(t, func(t *testing.T, store *aggregate.Store) {
		c := onlyRecord(t, runConnections(t, late, store))
		l := c.Lifecycle
		if c.SrcIP != obsClient || l.DirectionSource != directionSYN || l.DirectionChanges != 1 || !l.HandshakeComplete || l.LatePackets != 1 || c.Timing.MaxIdle != timingApproximate {
			t.Fatalf("late SYN: %s %+v %+v", c.SrcIP, l, c.Timing)
		}
		if c.TimestampFirst != timed[0].Metadata().Timestamp.UnixNano() || c.Timing.SYNToSYNACKNS != ms(1) {
			t.Fatalf("late SYN start %d rtt %d", c.TimestampFirst, c.Timing.SYNToSYNACKNS)
		}
	})
}

func TestConnectionMidstreamResetAndSequenceEvidence(t *testing.T) {
	connectionConcurrencySetup(t)
	rst := obsC2S(141, 0, nil)
	rst.rst = true
	packets := helloSegmentPackets(t, []helloSegment{
		obsS2C(900, 101, []byte("220 ready")),
		obsC2S(101, 909, []byte("0123456789")),
		obsC2S(101, 909, []byte("0123456789")), // retransmission
		obsC2S(131, 909, []byte("0123456789")), // 20 bytes skipped
		rst,
	})
	storeModes(t, func(t *testing.T, store *aggregate.Store) {
		c := onlyRecord(t, runConnections(t, packets, store))
		l, tm, a := c.Lifecycle, c.Timing, c.Activity
		if c.SrcIP != obsServer || !l.Midstream || l.DirectionSource != directionFirstPacket || l.SequenceRegressions != 1 || l.SequenceGapBytes != 20 {
			t.Fatalf("lifecycle %s %+v", c.SrcIP, l)
		}
		if !l.ServerRST || l.ClientRST || a.TerminationReason != "rst" {
			t.Fatalf("reset %+v %s", l, a.TerminationReason)
		}
		if tm.SYNToSYNACK != timingMidstream || tm.ClientHelloToServerHello != timingUnobserved || tm.FirstPayloadToResponse != timingMeasured || tm.FirstPayloadToResponseNS != ms(1) {
			t.Fatalf("timing %+v", tm)
		}
		if a.ProductiveDurationNS != c.Duration {
			t.Fatalf("productive %d duration %d", a.ProductiveDurationNS, c.Duration)
		}
	})
}

// Zeek starts a new connection for packets after tcp_reset_delay; they are
// not productive time for this observation.
func TestConnectionProductiveDurationStopsAfterResetLinger(t *testing.T) {
	connectionConcurrencySetup(t)
	syn := obsC2S(100, 0, nil)
	syn.syn = true
	rst := obsC2S(101, 0, nil)
	rst.rst = true
	fin := obsS2C(900, 101, nil)
	fin.fin = true
	packets := helloSegmentPackets(t, []helloSegment{syn, obsC2S(101, 0, []byte("x")), rst, obsS2C(900, 101, nil), fin})
	packets[3].Metadata().Timestamp = packets[2].Metadata().Timestamp.Add(4 * time.Second)
	packets[4].Metadata().Timestamp = packets[2].Metadata().Timestamp.Add(6 * time.Second)
	storeModes(t, func(t *testing.T, store *aggregate.Store) {
		c := onlyRecord(t, runConnections(t, packets, store))
		if want := ms(2) + int64(4*time.Second); c.Activity.ProductiveDurationNS != want || c.Duration != ms(2)+int64(6*time.Second) || c.Activity.TerminationReason != "rst" {
			t.Fatalf("productive %d duration %d %s", c.Activity.ProductiveDurationNS, c.Duration, c.Activity.TerminationReason)
		}
	})
}

func TestConnectionUnansweredSYNAndUDP(t *testing.T) {
	connectionConcurrencySetup(t)
	syn := obsC2S(100, 0, nil)
	syn.syn = true
	storeModes(t, func(t *testing.T, store *aggregate.Store) {
		c := onlyRecord(t, runConnections(t, helloSegmentPackets(t, []helloSegment{syn}), store))
		if c.Timing.SYNToSYNACK != timingMissingPeer || c.Timing.MaxIdle != timingUnobserved || c.Activity.TerminationReason != "open" {
			t.Fatalf("unanswered %+v %s", c.Timing, c.Activity.TerminationReason)
		}
	})
	storeModes(t, func(t *testing.T, store *aggregate.Store) {
		c := onlyRecord(t, runConnections(t, []gopacket.Packet{udpPacket(t, obsClient, obsServer, 5353, 53, 0), udpPacket(t, obsServer, obsClient, 53, 5353, 3)}, store))
		tm := c.Timing
		if tm.SYNToSYNACK != timingNotTCP || tm.ClientHelloToServerHello != timingNotTCP || tm.FirstPayloadToResponse != timingMeasured || tm.FirstPayloadToResponseNS != ms(3) || c.Lifecycle.Midstream {
			t.Fatalf("udp %+v", tm)
		}
	})
}

func TestTimingIntervalStates(t *testing.T) {
	for _, tc := range []struct {
		start, end                         int64
		hasStart, hasEnd, closed, badClock bool
		want                               string
	}{
		{1, 3, true, true, false, false, timingMeasured},
		{3, 1, true, true, false, false, timingInvalidClock},
		{1, 0, true, false, false, false, timingPending},
		{1, 0, true, false, true, false, timingMissingPeer},
		{0, 1, false, true, false, false, timingMidstream},
		{0, 0, false, false, true, false, timingUnobserved},
		{1, 3, true, true, false, true, timingInvalidClock},
	} {
		if _, got := interval(tc.start, tc.end, tc.hasStart, tc.hasEnd, tc.closed, tc.badClock); got != tc.want {
			t.Errorf("%+v: got %s", tc, got)
		}
	}
}

func udpPacket(t *testing.T, src, dst string, sport, dport layers.UDPPort, offsetMS int64) gopacket.Packet {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.ParseIP(src).To4(), DstIP: net.ParseIP(dst).To4()}
	udp := &layers.UDP{SrcPort: sport, DstPort: dport}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, udp, gopacket.Payload("payload")); err != nil {
		t.Fatal(err)
	}
	p := gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	p.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: helloEpoch.Add(time.Duration(offsetMS) * time.Millisecond), CaptureLength: len(buf.Bytes()), Length: len(buf.Bytes())}
	return p
}

func TestConnectionPrefixFollowsCaptureOrder(t *testing.T) {
	connectionConcurrencySetup(t)
	conf.ConnectionPrefixPackets = 3
	syn := obsC2S(100, 0, nil)
	syn.syn = true
	synack := obsS2C(900, 101, nil)
	synack.syn, synack.ack = true, true
	timed := helloSegmentPackets(t, []helloSegment{syn, synack, obsC2S(101, 901, []byte("abc")), obsS2C(901, 104, []byte("de"))})
	storeModes(t, func(t *testing.T, store *aggregate.Store) {
		// The SYN-ACK arrives first and the SYN late: the endpoints swap once
		// and the recorded directions swap with them.
		c := onlyRecord(t, runConnections(t, []gopacket.Packet{timed[1], timed[0], timed[2], timed[3]}, store))
		x := c.Prefix
		if x == nil || x.Horizon != 3 || x.Length != 3 || len(x.GapNS) != 3 || len(x.TCPFlags) != 3 {
			t.Fatalf("prefix %+v", x)
		}
		if want := []bool{false, true, true}; !slices.Equal(x.FromClient, want) {
			t.Fatalf("directions %v", x.FromClient)
		}
		if !slices.Equal(x.GapNS, []int64{0, -ms(1), ms(2)}) || x.LatePackets != 1 {
			t.Fatalf("gaps %v late %d", x.GapNS, x.LatePackets)
		}
		if len(x.EntryMeasured) != 3 || types.HasMeasured(uint64(x.EntryMeasured[0]), types.MeasuredPrefixGapNS) || !types.HasMeasured(uint64(x.EntryMeasured[0]), types.MeasuredPrefixPayloadBytes) || !types.HasMeasured(uint64(x.EntryMeasured[1]), types.MeasuredPrefixGapNS) {
			t.Fatalf("prefix presence %v payload %v", x.EntryMeasured, x.PayloadBytes)
		}
		if !slices.Equal(x.TCPFlags, []uint32{2 | 16, 2, 8 | 16}) || !slices.Equal(x.PayloadBytes, []uint32{0, 0, 3}) {
			t.Fatalf("flags %v payload %v", x.TCPFlags, x.PayloadBytes)
		}
		if x.WireBytes[2] != uint32(len(timed[2].Data())) {
			t.Fatalf("wire %v", x.WireBytes)
		}
	})
	storeModes(t, func(t *testing.T, store *aggregate.Store) {
		c := onlyRecord(t, runConnections(t, []gopacket.Packet{udpPacket(t, obsClient, obsServer, 5353, 53, 0)}, store))
		if x := c.Prefix; x == nil || x.Length != 1 || len(x.TCPFlags) != 0 || !x.FromClient[0] {
			t.Fatalf("short UDP prefix %+v", x)
		}
	})
	conf.ConnectionPrefixPackets = 0
	storeModes(t, func(t *testing.T, store *aggregate.Store) {
		if c := onlyRecord(t, runConnections(t, timed, store)); c.Prefix != nil {
			t.Fatal("prefix without opt-in")
		}
	})
}
