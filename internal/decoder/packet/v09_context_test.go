package packet

import (
	"math"
	"net"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/dreadl0ck/netcap/types"
)

func v09Setup(t *testing.T) {
	t.Helper()
	connectionConcurrencySetup(t)
	SetV09Context(true)
	t.Cleanup(func() { SetV09Context(false) })
}

func ethIPv4(srcMAC, dstMAC net.HardwareAddr, src, dst string, proto layers.IPProtocol) (*layers.Ethernet, *layers.IPv4) {
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: dstMAC, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: proto, SrcIP: net.ParseIP(src).To4(), DstIP: net.ParseIP(dst).To4()}
	return eth, ip
}

func serializePkt(t *testing.T, ts time.Time, layersIn ...gopacket.SerializableLayer) gopacket.Packet {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, layersIn...); err != nil {
		t.Fatal(err)
	}
	p := gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	p.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(buf.Bytes()), Length: len(buf.Bytes())}
	return p
}

func tcpPkt(t *testing.T, ts time.Time, src, dst string, sport, dport layers.TCPPort) gopacket.Packet {
	t.Helper()
	eth, ip := ethIPv4(net.HardwareAddr{2, 0, 0, 0, 0, 1}, net.HardwareAddr{2, 0, 0, 0, 0, 2}, src, dst, layers.IPProtocolTCP)
	tcp := &layers.TCP{SrcPort: sport, DstPort: dport, Seq: 1, Window: 65535, SYN: true}
	if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	return serializePkt(t, ts, eth, ip, tcp)
}

func dnsPkt(t *testing.T, ts time.Time, src, dst string, sport, dport layers.UDPPort, qr bool, name string, qtype layers.DNSType, rcode layers.DNSResponseCode) gopacket.Packet {
	t.Helper()
	eth, ip := ethIPv4(net.HardwareAddr{2, 0, 0, 0, 0, 1}, net.HardwareAddr{2, 0, 0, 0, 0, 2}, src, dst, layers.IPProtocolUDP)
	udp := &layers.UDP{SrcPort: sport, DstPort: dport}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	dns := &layers.DNS{ID: 7, QR: qr, RD: true, ResponseCode: rcode, Questions: []layers.DNSQuestion{{Name: []byte(name), Type: qtype, Class: layers.DNSClassIN}}}
	return serializePkt(t, ts, eth, ip, udp, dns)
}

func arpPkt(t *testing.T, ts time.Time, op uint16, sha net.HardwareAddr, spa, tpa net.IP) gopacket.Packet {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: sha, DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeARP}
	arp := &layers.ARP{
		AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4,
		HwAddressSize: 6, ProtAddressSize: 4, Operation: op,
		SourceHwAddress: []byte(sha), SourceProtAddress: []byte(spa.To4()),
		DstHwAddress: []byte{0, 0, 0, 0, 0, 0}, DstProtAddress: []byte(tpa.To4()),
	}
	return serializePkt(t, ts, eth, arp)
}

func connBySrcPort(t *testing.T, port string) *connection {
	t.Helper()
	conns.Lock()
	defer conns.Unlock()
	for _, c := range conns.Items {
		if c.SrcPort == port {
			return c
		}
	}
	t.Fatalf("no connection with src port %s", port)
	return nil
}

func writeConnRow(t *testing.T, conn *connection) *connectionTestWriter {
	t.Helper()
	w := &connectionTestWriter{}
	if err := writeConnectionRecord(&Decoder{Writer: w}, conn, true); err != nil {
		t.Fatal(err)
	}
	if len(w.records) != 1 {
		t.Fatalf("wrote %d rows", len(w.records))
	}
	return w
}

func TestV09ContextDisabledLeavesFieldsNil(t *testing.T) {
	connectionConcurrencySetup(t)
	SetV09Context(false)
	handlePacket(tcpPkt(t, time.Unix(1700000000, 0), "192.0.2.10", "198.51.100.20", 40000, 443))
	got := writeConnRow(t, connBySrcPort(t, "40000")).records[0]
	if got.L2Context != nil || got.DNSQuery != nil || got.PeerHistory != nil {
		t.Fatalf("v0.8 default emitted v0.9 fields: l2=%v dns=%v peer=%v", got.L2Context, got.DNSQuery, got.PeerHistory)
	}
}

func TestV09ARPDoesNotLeakIntoEarlierFlow(t *testing.T) {
	v09Setup(t)
	base := time.Unix(1700000000, 0)
	handlePacket(tcpPkt(t, base, "192.0.2.10", "198.51.100.20", 40000, 502))
	first := writeConnRow(t, connBySrcPort(t, "40000")).records[0]
	if first.L2Context == nil {
		t.Fatal("missing L2 context")
	}
	if first.L2Context.SrcGratuitousARP300S != 0 || first.L2Context.SrcMACsPerIP != 0 {
		t.Fatalf("empty ARP history: %+v", first.L2Context)
	}

	handlePacket(arpPkt(t, base.Add(time.Second), 2, net.HardwareAddr{2, 0, 0, 0, 0, 99}, net.ParseIP("192.0.2.10"), net.ParseIP("192.0.2.10")))
	stale := writeConnRow(t, connBySrcPort(t, "40000")).records[0]
	if stale.L2Context.SrcGratuitousARP300S != 0 {
		t.Fatalf("later ARP leaked into earlier snapshot clock: %+v", stale.L2Context)
	}

	handlePacket(tcpPkt(t, base.Add(2*time.Second), "192.0.2.10", "198.51.100.20", 40000, 502))
	later := writeConnRow(t, connBySrcPort(t, "40000")).records[0]
	if later.L2Context.SrcGratuitousARP300S == 0 || later.L2Context.SrcMACsPerIP == 0 || later.L2Context.Broadcast300S == 0 {
		t.Fatalf("later snapshot missing ARP signals: %+v", later.L2Context)
	}
	if !later.L2Context.SrcMACMismatch {
		t.Fatalf("expected source MAC mismatch after spoofed ARP: %+v", later.L2Context)
	}
	if first.L2Context.SrcGratuitousARP300S != 0 {
		t.Fatal("later ARP mutated the earlier snapshot")
	}
}

func TestV09DNSLexicalOnTunnelFlow(t *testing.T) {
	v09Setup(t)
	base := time.Unix(1700000000, 0)
	handlePacket(dnsPkt(t, base, "192.0.2.10", "192.0.2.53", 53000, 53, false, "a8f3c91e0b77d2aa.exfil.example.com", layers.DNSTypeTXT, 0))
	handlePacket(dnsPkt(t, base.Add(time.Millisecond), "192.0.2.53", "192.0.2.10", 53, 53000, true, "a8f3c91e0b77d2aa.exfil.example.com", layers.DNSTypeTXT, layers.DNSResponseCodeNXDomain))
	got := writeConnRow(t, connBySrcPort(t, "53000")).records[0].DNSQuery
	if got == nil || !got.Present || !got.TXT || got.QueryCount != 1 || got.ResponseCount != 1 {
		t.Fatalf("dns query summary: %+v", got)
	}
	if got.QNameEntropy == 0 || got.MaxLabelLen < 16 || got.NXDomainRate == 0 {
		t.Fatalf("lexical/nxdomain features: %+v", got)
	}
	if got.HostUniqueSubdomains300S == 0 {
		t.Fatalf("host unique subdomains: %+v", got)
	}
}

func TestV09PeerHistoryBeaconAndNovelty(t *testing.T) {
	v09Setup(t)
	base := time.Unix(1700000000, 0)
	handlePacket(tcpPkt(t, base, "192.0.2.10", "198.51.100.20", 40000, 443))
	handlePacket(tcpPkt(t, base.Add(10*time.Second), "192.0.2.10", "198.51.100.20", 40001, 443))
	handlePacket(tcpPkt(t, base.Add(20*time.Second), "192.0.2.10", "198.51.100.20", 40002, 443))

	first := writeConnRow(t, connBySrcPort(t, "40000")).records[0]
	if first.PeerHistory == nil || !first.PeerHistory.ServiceUnseen || first.PeerHistory.BeaconCount != 1 {
		t.Fatalf("first observation leaked later beacons: %+v", first.PeerHistory)
	}
	if !math.IsNaN(first.PeerHistory.BeaconIATCV) {
		t.Fatalf("first beacon CV should be NaN, got %v", first.PeerHistory.BeaconIATCV)
	}

	third := writeConnRow(t, connBySrcPort(t, "40002")).records[0]
	if third.PeerHistory.ServiceUnseen || third.PeerHistory.BeaconCount != 3 {
		t.Fatalf("third beacon: %+v", third.PeerHistory)
	}
	if third.PeerHistory.BeaconIATCV != 0 {
		t.Fatalf("regular IAT CV=%v", third.PeerHistory.BeaconIATCV)
	}
}

func TestV09InitialSnapshotKeepsDNSAndPeerHistory(t *testing.T) {
	v09Setup(t)
	EnableInitialSnapshots(true)
	t.Cleanup(func() { EnableInitialSnapshots(false) })
	base := time.Unix(1700000000, 0)
	handlePacket(dnsPkt(t, base, "192.0.2.10", "192.0.2.53", 53000, 53, false, "init.example.com", layers.DNSTypeA, 0))
	handlePacket(tcpPkt(t, base.Add(time.Second), "192.0.2.10", "198.51.100.20", 40000, 443))

	w := &connectionTestWriter{}
	d := &Decoder{Writer: w, Checkpoint: &types.ConnectionCheckpoint{Reason: "interval", SnapshotAtNS: base.Add(2 * time.Second).UnixNano(), AvailableInputPacketOrdinal: 2}}
	if _, err := writeInitialSnapshots(d); err != nil {
		t.Fatal(err)
	}
	if len(w.records) != 2 {
		t.Fatalf("initial rows=%d, want 2", len(w.records))
	}
	var dnsRow, tcpRow *types.Connection
	for _, rec := range w.records {
		if rec.DstPort == "53" {
			dnsRow = rec
		}
		if rec.DstPort == "443" {
			tcpRow = rec
		}
	}
	if dnsRow == nil || dnsRow.DNSQuery == nil || !dnsRow.DNSQuery.Present || dnsRow.DNSQuery.QueryCount != 1 {
		t.Fatalf("initial DNS snapshot missing query context: %+v", dnsRow)
	}
	if dnsRow.PeerHistory == nil || dnsRow.L2Context == nil {
		t.Fatalf("initial DNS snapshot missing restamped v0.9 fields: peer=%v l2=%v", dnsRow.PeerHistory, dnsRow.L2Context)
	}
	if tcpRow == nil || tcpRow.PeerHistory == nil || tcpRow.L2Context == nil {
		t.Fatalf("initial TCP snapshot missing restamped v0.9 fields: %+v", tcpRow)
	}
	if tcpRow.PeerHistory.SrcStarts300S != 2 {
		t.Fatalf("initial TCP peer history=%+v", tcpRow.PeerHistory)
	}
}

// Without further packets the live record is written again as it stands.
func TestV09FirstPacketStampsTheLiveRecord(t *testing.T) {
	v09Setup(t)
	EnableInitialSnapshots(true)
	t.Cleanup(func() { EnableInitialSnapshots(false) })
	handlePacket(tcpPkt(t, time.Unix(1700000000, 0), "192.0.2.10", "198.51.100.20", 40000, 443))
	if c := connBySrcPort(t, "40000"); c.PeerHistory == nil || c.L2Context == nil {
		t.Fatalf("single-packet connection has no context: peer=%v l2=%v", c.PeerHistory, c.L2Context)
	}
}

func TestV09StampIsDeterministic(t *testing.T) {
	v09Setup(t)
	handlePacket(tcpPkt(t, time.Unix(1700000000, 0), "192.0.2.10", "198.51.100.20", 40000, 443))
	conn := connBySrcPort(t, "40000")
	a := writeConnRow(t, conn).records[0]
	b := writeConnRow(t, conn).records[0]
	if a.PeerHistory.BeaconCount != b.PeerHistory.BeaconCount || a.L2Context.Broadcast300S != b.L2Context.Broadcast300S {
		t.Fatal("nondeterministic v0.9 stamp")
	}
	if a.PeerHistory.SrcStarts300S != b.PeerHistory.SrcStarts300S || a.L2Context.SrcARP300S != b.L2Context.SrcARP300S {
		t.Fatal("nondeterministic v0.9 counters")
	}
}
