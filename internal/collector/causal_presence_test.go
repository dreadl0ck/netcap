package collector

import (
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/gogo/protobuf/proto"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/dreadl0ck/netcap/internal/decoder/packet"
	"github.com/dreadl0ck/netcap/types"
)

func TestTLSRecordOwnershipSurvivesPortReuse(t *testing.T) {
	wire, input := newBookCapture(t)
	writeTLSFlow(t, wire, 1000, 5000, 0x11)
	writeTLSFlow(t, wire, 9000, 7000, 0x22)
	var connections []*types.Connection
	var records []*types.TLSRecord
	cfg := ultimateCaptureConfig(t.TempDir(), 1, 0)
	cfg.DecoderConfig.IncludeDecoders = "Connection,TLSRecord"
	cfg.DecoderConfig.ProtocolEvidence = true
	cfg.ReassembleConnections = true
	cfg.DecoderConfig.RecordObserver = func(m proto.Message) {
		switch row := m.(type) {
		case *types.Connection:
			connections = append(connections, proto.Clone(row).(*types.Connection))
		case *types.TLSRecord:
			records = append(records, proto.Clone(row).(*types.TLSRecord))
		}
	}
	if err := New(cfg).CollectPcap(input); err != nil {
		t.Fatal(err)
	}
	owners := map[string]uint64{}
	for _, row := range connections {
		if row.TransportProto != "TCP" || row.DstPort != "443" && row.SrcPort != "443" {
			continue
		}
		first := uint64(0)
		if row.Activity != nil {
			first = row.Activity.FirstPacketOrdinal
		}
		if prev, ok := owners[row.ObservationID]; !ok || first > 0 && (prev == 0 || first < prev) {
			owners[row.ObservationID] = first
		}
	}
	if len(owners) != 2 {
		t.Fatalf("port reuse produced %d observations: %+v", len(owners), connections)
	}
	seen := map[string]bool{}
	if len(records) == 0 {
		t.Fatal("no TLS records")
	}
	for _, record := range records {
		if record.ParentObservationID == "" {
			continue
		}
		first, ok := owners[record.ParentObservationID]
		if !ok {
			t.Fatalf("record %d maps to unknown observation %q", record.Index, record.ParentObservationID)
		}
		if first == 0 || record.AvailableInputPacketOrdinal < first {
			t.Fatalf("record ordinal %d precedes owner %q first packet %d", record.AvailableInputPacketOrdinal, record.ParentObservationID, first)
		}
		seen[record.ParentObservationID] = true
	}
	if len(seen) != 2 {
		t.Fatalf("records did not cover both observations: seen %v records %+v", seen, records)
	}
}

func writeTLSFlow(t *testing.T, wire *bookCapture, seq, ack uint32, marker byte) {
	t.Helper()
	send := func(reverse bool, syn, fin bool, payload string) {
		src, dst := "10.0.0.1", "10.0.0.2"
		sport, dport := uint16(40000), uint16(443)
		sq, aq := seq, ack
		if reverse {
			src, dst = dst, src
			sport, dport = dport, sport
			sq, aq = ack, seq
		}
		tcp := &layers.TCP{SrcPort: layers.TCPPort(sport), DstPort: layers.TCPPort(dport), Seq: sq, Ack: aq, SYN: syn, FIN: fin, ACK: !syn || reverse, PSH: payload != "", Window: 65535}
		wire.packet(src, dst, tcp, payload, false)
		n := uint32(len(payload))
		if syn || fin {
			n++
		}
		if reverse {
			ack += n
		} else {
			seq += n
		}
	}
	send(false, true, false, "")
	send(true, true, false, "")
	send(false, false, false, "")
	send(false, false, false, string([]byte{23, 3, 3, 0, 1, marker}))
	send(true, false, false, "")
	send(false, false, true, "")
	send(true, false, true, "")
}

func TestCausalDeviceKeyFollowsHostnameBinding(t *testing.T) {
	wire, input := newBookCapture(t)
	seq := uint32(1000)
	for range 49 {
		wire.packet("10.0.0.1", "10.0.0.2", &layers.TCP{SrcPort: 40000, DstPort: 9000, Seq: seq, Ack: 1, ACK: true, PSH: true, Window: 65535}, "x", false)
		seq++
	}
	writeDHCPHostname(t, wire, net.HardwareAddr{2, 0, 0, 0, 0, 1}, "sensor-a")
	for range 15 {
		wire.packet("10.0.0.1", "10.0.0.2", &layers.TCP{SrcPort: 40000, DstPort: 9000, Seq: seq, Ack: 1, ACK: true, PSH: true, Window: 65535}, "y", false)
		seq++
	}
	cfg := ultimateCaptureConfig(t.TempDir(), 1, 0)
	cfg.DecoderConfig.IncludeDecoders = "Connection"
	cfg.ReassembleConnections = false
	cfg.ConnectionSnapshotPackets = 10
	rows := collectConnections(t, cfg, input)
	var early, late int
	for _, row := range rows {
		if row.TransportProto != "TCP" || row.Checkpoint == nil {
			continue
		}
		macOnly := packet.CausalDeviceID(row.NetworkScope, row.SrcMAC, row.SrcIP, "")
		named := packet.CausalDeviceID(row.NetworkScope, row.SrcMAC, row.SrcIP, "sensor-a")
		dst := packet.CausalDeviceID(row.NetworkScope, row.DstMAC, row.DstIP, "")
		switch {
		case row.Checkpoint.AvailableInputPacketOrdinal < 50:
			early++
			if row.SrcDeviceID != macOnly || row.DstDeviceID != dst {
				t.Fatalf("row available at %d back-filled the hostname: src %s want %s", row.Checkpoint.AvailableInputPacketOrdinal, row.SrcDeviceID, macOnly)
			}
		default:
			late++
			if row.SrcDeviceID != named || row.DstDeviceID != dst {
				t.Fatalf("row available at %d kept the pre-binding key: src %s want %s", row.Checkpoint.AvailableInputPacketOrdinal, row.SrcDeviceID, named)
			}
		}
	}
	if early == 0 || late == 0 {
		t.Fatalf("expected rows on both sides of packet 50, early %d late %d (%d rows)", early, late, len(rows))
	}
}

func writeDHCPHostname(t *testing.T, wire *bookCapture, client net.HardwareAddr, hostname string) {
	t.Helper()
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(10, 0, 0, 2), DstIP: net.IPv4(10, 0, 0, 1)}
	udp := &layers.UDP{SrcPort: 67, DstPort: 68}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	name := []byte(hostname)
	dhcp := &layers.DHCPv4{
		Operation: layers.DHCPOpReply, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6,
		ClientHWAddr: client, YourClientIP: net.IPv4(10, 0, 0, 1),
		Options: layers.DHCPOptions{
			{Type: layers.DHCPOptMessageType, Length: 1, Data: []byte{byte(layers.DHCPMsgTypeAck)}},
			{Type: layers.DHCPOptHostname, Length: uint8(len(name)), Data: name},
		},
	}
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, DstMAC: client, EthernetType: layers.EthernetTypeIPv4}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, udp, dhcp); err != nil {
		t.Fatal(err)
	}
	data := buf.Bytes()
	ts := time.Unix(1700000000, int64(wire.n)*100000+int64(wire.offset))
	if err := wire.w.WritePacket(gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(data), Length: len(data)}, data); err != nil {
		t.Fatal(err)
	}
	wire.n++
}

func TestAvailablePacketNSIgnoresReplaySpeed(t *testing.T) {
	input, _ := writeSnapshotContractFixture(t, 0)
	stamps := pcapTimestamps(t, input)
	run := func() []*types.Connection {
		cfg := ultimateCaptureConfig(t.TempDir(), 1, 0)
		cfg.DecoderConfig.IncludeDecoders = "Connection"
		cfg.ReassembleConnections = false
		cfg.ConnectionSnapshotInterval = 2 * time.Second
		return collectConnections(t, cfg, input)
	}
	first := run()
	time.Sleep(30 * time.Millisecond)
	second := run()
	if len(first) == 0 || len(first) != len(second) {
		t.Fatalf("replays diverged: %d and %d rows", len(first), len(second))
	}
	for i, row := range first {
		if row.Checkpoint == nil || row.Checkpoint.AvailableInputPacketOrdinal == 0 {
			t.Fatalf("row %d has no availability ordinal", i)
		}
		ordinal := row.Checkpoint.AvailableInputPacketOrdinal
		if ordinal > uint64(len(stamps)) {
			t.Fatalf("ordinal %d outside the capture", ordinal)
		}
		want := stamps[ordinal-1]
		if row.AvailablePacketNS != want || second[i].AvailablePacketNS != want || row.AvailableAtNS != 0 || second[i].AvailableAtNS != 0 {
			t.Fatalf("row %d packet time %d/%d want %d (ordinal %d); wall times %d %d", i, row.AvailablePacketNS, second[i].AvailablePacketNS, want, ordinal, row.AvailableAtNS, second[i].AvailableAtNS)
		}
	}
}

func pcapTimestamps(t *testing.T, path string) []int64 {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var stamps []int64
	for {
		_, ci, err := r.ReadPacketData()
		if err == io.EOF {
			return stamps
		}
		if err != nil {
			t.Fatal(err)
		}
		stamps = append(stamps, ci.Timestamp.UnixNano())
	}
}
