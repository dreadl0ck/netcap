package packet

import (
	"bytes"
	"math"
	"net"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/dreadl0ck/netcap/internal/aggregate"
	"github.com/dreadl0ck/netcap/internal/packetview"
	"github.com/dreadl0ck/netcap/internal/packetview/testutil"
	"github.com/dreadl0ck/netcap/types"
)

// Fragmented UDP is admitted once, after IP reassembly, but NumPackets64 counts
// every captured fragment. Statistics used to increment once per admission, so
// Client.Packets + Server.Packets fell short of NumPackets64 (often exactly half,
// with Server.Packets still zero on a one-way flow).
func TestFragmentedConnectionStatisticsMatchPacketCount(t *testing.T) {
	connectionConcurrencySetup(t)
	conf.ConnectionStatistics = true
	conf.ConnectionPrefixPackets = 30
	EnableInitialSnapshots(false)

	payload := bytes.Repeat([]byte{0x61}, 100)
	cases := []struct {
		name      string
		v6, tcp   bool
		duplicate bool
	}{
		{name: "udp4"},
		{name: "udp6", v6: true},
		{name: "tcp4", tcp: true},
		{name: "udp4-duplicate-fragment", duplicate: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			storeModes(t, func(t *testing.T, store *aggregate.Store) {
				conf.AggregateStore = store
				ResetConnections()
				t.Cleanup(func() { conf.AggregateStore = nil })

				proc := packetview.New(packetview.Limits{})
				logical := reassembleStatistics(t, proc, statisticsDatagram(t, tc.v6, false, tc.tcp, payload), 9, tc.duplicate)
				refs := packetview.FromCapture(logical.Metadata().CaptureInfo).Packets
				if len(refs) < 2 {
					t.Fatalf("reassembly kept %d fragments", len(refs))
				}
				admitStatistics(logical)

				w := &connectionTestWriter{}
				decoder := &Decoder{Writer: w}
				if n := connectionDecoder.FlushState(decoder); n != 1 {
					t.Fatalf("snapshot wrote %d records", n)
				}
				reply := admitPlainStatistics(t, proc, statisticsDatagram(t, tc.v6, true, tc.tcp, payload), 5)
				replyRefs := packetview.FromCapture(reply.Metadata().CaptureInfo).Packets
				if len(replyRefs) != 1 {
					t.Fatalf("reply refs %d", len(replyRefs))
				}
				admitStatistics(reply)
				if err := connectionDecoder.DeInit(decoder); err != nil {
					t.Fatal(err)
				}
				if len(w.records) != 2 {
					t.Fatalf("got %d records, want snapshot and final", len(w.records))
				}
				snap, final := w.records[0], w.records[1]
				checkFragmentSnapshot(t, snap, refs, payload)
				checkFragmentFinal(t, final, snap, replyRefs, payload)
			})
		})
	}
}

func checkFragmentSnapshot(t *testing.T, c *types.Connection, refs []*types.CapturePacketRef, payload []byte) {
	t.Helper()
	wires := wireSum(refs)
	s := c.Statistics
	if s == nil || s.Client == nil || s.Server == nil {
		t.Fatal("missing statistics")
	}
	// The reported failure: one-way fragmented UDP has Server.Packets == 0 and
	// Client.Packets == NumPackets64/2, because each datagram was counted once.
	if s.Server.Packets != 0 || s.Client.Packets != uint64(len(refs)) || int64(s.Client.Packets) != c.NumPackets64 || c.NumPackets != int32(c.NumPackets64) {
		t.Fatalf("snapshot packets client=%d server=%d num=%d/%d fragments=%d", s.Client.Packets, s.Server.Packets, c.NumPackets, c.NumPackets64, len(refs))
	}
	if c.PacketsClientToServer != c.NumPackets64 || c.PacketsServerToClient != 0 || s.Client.Packets != uint64(c.PacketsClientToServer) {
		t.Fatalf("directional counters %+v stats %d", []int64{c.PacketsClientToServer, c.PacketsServerToClient}, s.Client.Packets)
	}
	if c.BytesClientToServer != wires || c.BytesServerToClient != 0 || c.TotalSize64 != wires || c.AppPayloadSize64 != int64(len(payload)) {
		t.Fatalf("bytes c2s=%d s2c=%d total=%d payload=%d want wires=%d payload=%d", c.BytesClientToServer, c.BytesServerToClient, c.TotalSize64, c.AppPayloadSize64, wires, len(payload))
	}
	if c.ReassembledDatagrams != 1 {
		t.Fatalf("reassembled datagrams %d", c.ReassembledDatagrams)
	}
	if s.Client.PayloadPackets != 1 || s.Client.SmallPayloadPackets != 0 || s.DirectionSwitches != 0 || s.Bursts != 1 || s.MaxBurstPackets != s.Client.Packets || s.CurrentBurstPackets != s.Client.Packets {
		t.Fatalf("client shape %+v switches %d bursts %d/%d", s.Client, s.DirectionSwitches, s.Bursts, s.MaxBurstPackets)
	}
	minSize, maxSize := refs[0].WireLength, refs[0].WireLength
	var sum float64
	for _, ref := range refs {
		minSize, maxSize = min(minSize, ref.WireLength), max(maxSize, ref.WireLength)
		sum += float64(ref.WireLength)
	}
	mean := sum / float64(len(refs))
	if s.Client.MinWireBytes != uint32(minSize) || s.Client.MaxWireBytes != uint32(maxSize) || math.Abs(s.Client.MeanWireBytes-mean) > 1e-6 {
		t.Fatalf("wire sizes min=%d max=%d mean=%v want %d %d %v", s.Client.MinWireBytes, s.Client.MaxWireBytes, s.Client.MeanWireBytes, minSize, maxSize, mean)
	}
	if s.Client.Gaps != uint64(len(refs)-1) || s.Client.LastNS != refs[len(refs)-1].Timestamp || s.LastNS != refs[len(refs)-1].Timestamp || s.IdlePeriods != 0 || s.LatePackets != 0 {
		t.Fatalf("gaps %+v last %d/%d idle %d late %d", s.Client, s.Client.LastNS, s.LastNS, s.IdlePeriods, s.LatePackets)
	}
	gap := refs[1].Timestamp - refs[0].Timestamp
	if s.Client.MinGapNS != gap || s.Client.MaxGapNS < gap {
		t.Fatalf("fragment gap min=%d max=%d want %d", s.Client.MinGapNS, s.Client.MaxGapNS, gap)
	}
	// Prefix is one slot per admitted datagram. Its wire bytes are the Accounting
	// total, so a short flow's prefix sums to TotalSize without matching NumPackets64.
	if c.Prefix == nil || c.Prefix.Length != 1 || len(c.Prefix.WireBytes) != 1 || int64(c.Prefix.WireBytes[0]) != wires || !c.Prefix.FromClient[0] {
		t.Fatalf("prefix %+v wires %d", c.Prefix, wires)
	}
}

func checkFragmentFinal(t *testing.T, c, snap *types.Connection, reply []*types.CapturePacketRef, payload []byte) {
	t.Helper()
	s := c.Statistics
	wantPackets := snap.NumPackets64 + int64(len(reply))
	if s == nil || int64(s.Client.Packets+s.Server.Packets) != c.NumPackets64 || c.NumPackets64 != wantPackets || c.NumPackets != int32(c.NumPackets64) {
		t.Fatalf("final packets client=%d server=%d num=%d/%d want %d", s.GetClient().GetPackets(), s.GetServer().GetPackets(), c.NumPackets, c.NumPackets64, wantPackets)
	}
	if s.Client.Packets != snap.Statistics.Client.Packets || s.Server.Packets != 1 || c.PacketsClientToServer != int64(s.Client.Packets) || c.PacketsServerToClient != int64(s.Server.Packets) {
		t.Fatalf("final directions client=%d server=%d c2s=%d s2c=%d", s.Client.Packets, s.Server.Packets, c.PacketsClientToServer, c.PacketsServerToClient)
	}
	if c.BytesClientToServer != snap.BytesClientToServer || c.BytesClientToServer+c.BytesServerToClient != c.TotalSize64 || c.AppPayloadSize64 != int64(len(payload))*2 {
		t.Fatalf("final bytes c2s=%d s2c=%d total=%d payload=%d", c.BytesClientToServer, c.BytesServerToClient, c.TotalSize64, c.AppPayloadSize64)
	}
	if s.Server.PayloadPackets != 1 || s.DirectionSwitches != 1 || s.Bursts != 2 || s.MaxBurstPackets != s.Client.Packets || s.Server.Packets != uint64(len(reply)) {
		t.Fatalf("final shape server=%+v switches=%d bursts=%d max=%d", s.Server, s.DirectionSwitches, s.Bursts, s.MaxBurstPackets)
	}
	var sum float64
	for _, ref := range reply {
		sum += float64(ref.WireLength)
	}
	if math.Abs(s.Server.MeanWireBytes-sum/float64(len(reply))) > 1e-6 || s.Server.Gaps != uint64(len(reply)-1) {
		t.Fatalf("reply sizes %+v want mean %v gaps %d", s.Server, sum/float64(len(reply)), len(reply)-1)
	}
	if c.Prefix == nil || c.Prefix.Length != 2 {
		t.Fatalf("prefix %+v", c.Prefix)
	}
	var prefixSum int64
	for _, n := range c.Prefix.WireBytes {
		prefixSum += int64(n)
	}
	if prefixSum != c.TotalSize64 || c.Prefix.FromClient[0] == c.Prefix.FromClient[1] {
		t.Fatalf("prefix wires %v sum %d total %d", c.Prefix.WireBytes, prefixSum, c.TotalSize64)
	}
	if c.SnapshotSequence != 2 || snap.SnapshotSequence != 1 || snap.ObservationID != c.ObservationID {
		t.Fatalf("snapshots %d/%d id %s/%s", snap.SnapshotSequence, c.SnapshotSequence, snap.ObservationID, c.ObservationID)
	}
}

func wireSum(refs []*types.CapturePacketRef) int64 {
	var n int64
	for _, ref := range refs {
		n += int64(ref.WireLength)
	}
	return n
}

func statisticsDatagram(t *testing.T, v6, reverse, tcp bool, payload []byte) []byte {
	t.Helper()
	src, dst := net.ParseIP("10.0.0.1").To4(), net.ParseIP("10.0.0.2").To4()
	if v6 {
		src, dst = net.ParseIP("2001:db8::1"), net.ParseIP("2001:db8::2")
	}
	if reverse {
		src, dst = dst, src
	}
	sport, dport := layers.UDPPort(50000), layers.UDPPort(53)
	if tcp {
		sport, dport = 50000, 80
	}
	if reverse {
		sport, dport = dport, sport
	}
	var network gopacket.SerializableLayer
	var transport gopacket.SerializableLayer
	if tcp {
		tcpLayer := &layers.TCP{SrcPort: layers.TCPPort(sport), DstPort: layers.TCPPort(dport), Seq: 1, ACK: true, PSH: true, Window: 65535}
		transport = tcpLayer
		if v6 {
			ip := &layers.IPv6{Version: 6, HopLimit: 64, SrcIP: src, DstIP: dst, NextHeader: layers.IPProtocolTCP}
			if err := tcpLayer.SetNetworkLayerForChecksum(ip); err != nil {
				t.Fatal(err)
			}
			network = ip
		} else {
			ip := &layers.IPv4{Version: 4, TTL: 64, SrcIP: src, DstIP: dst, Protocol: layers.IPProtocolTCP}
			if err := tcpLayer.SetNetworkLayerForChecksum(ip); err != nil {
				t.Fatal(err)
			}
			network = ip
		}
	} else {
		udp := &layers.UDP{SrcPort: sport, DstPort: dport}
		transport = udp
		if v6 {
			ip := &layers.IPv6{Version: 6, HopLimit: 64, SrcIP: src, DstIP: dst, NextHeader: layers.IPProtocolUDP}
			if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
				t.Fatal(err)
			}
			network = ip
		} else {
			ip := &layers.IPv4{Version: 4, TTL: 64, SrcIP: src, DstIP: dst, Protocol: layers.IPProtocolUDP}
			if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
				t.Fatal(err)
			}
			network = ip
		}
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, network, transport, gopacket.Payload(payload)); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// reassembleStatistics feeds IP fragments the way the collector does and returns
// the one datagram the Connection decoder is allowed to see.
func reassembleStatistics(t *testing.T, proc *packetview.Processor, ip []byte, id uint32, duplicate bool) gopacket.Packet {
	t.Helper()
	header := 20
	if ip[0]>>4 == 6 {
		header = 40
	}
	payload := len(ip) - header
	const cut = 64
	if payload <= cut {
		t.Fatalf("datagram payload %d is too small to fragment", payload)
	}
	parts := [][]byte{testutil.Fragment(ip, id, 0, cut, true)}
	if duplicate {
		parts = append(parts, parts[0])
	}
	parts = append(parts, testutil.Fragment(ip, id, cut, payload, false))
	var done gopacket.Packet
	for i, part := range parts {
		ordinal := uint64(i + 1)
		r := proc.Process(testutil.Packet(testutil.Ethernet(part), 0, ordinal), ordinal)
		if r.Packet != nil {
			done = r.Packet
		}
	}
	if done == nil || done.TransportLayer() == nil {
		t.Fatal("fragments did not reassemble to a transport datagram")
	}
	return done
}

func admitPlainStatistics(t *testing.T, proc *packetview.Processor, ip []byte, ordinal uint64) gopacket.Packet {
	t.Helper()
	r := proc.Process(testutil.Packet(testutil.Ethernet(ip), 0, ordinal), ordinal)
	if r.Packet == nil || r.Packet.TransportLayer() == nil {
		t.Fatalf("plain datagram status %s", r.Status)
	}
	return r.Packet
}

func admitStatistics(p gopacket.Packet) gopacket.Packet {
	p.Metadata().Timestamp = p.Metadata().CaptureInfo.Timestamp
	p.Metadata().Length = p.Metadata().CaptureInfo.Length
	p.Metadata().CaptureLength = p.Metadata().CaptureInfo.CaptureLength
	handlePacket(p)
	return p
}
