package collector

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/dreadl0ck/netcap/internal/decoder/config"
	"github.com/dreadl0ck/netcap/internal/decoder/packet"
	"github.com/dreadl0ck/netcap/internal/dnsaudit"
	"github.com/dreadl0ck/netcap/internal/resolvers"
	"github.com/dreadl0ck/netcap/types"
)

type dnsReplayCapture struct {
	t    *testing.T
	w    *pcapgo.Writer
	path string
	base time.Time
}

func newDNSReplayCapture(t *testing.T) *dnsReplayCapture {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dns-context.pcap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	w := pcapgo.NewWriterNanos(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	return &dnsReplayCapture{t: t, w: w, path: path, base: time.Unix(1700000000, 0)}
}

func (c *dnsReplayCapture) write(at time.Duration, layersOut ...gopacket.SerializableLayer) {
	c.t.Helper()
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, layersOut...); err != nil {
		c.t.Fatal(err)
	}
	data := buf.Bytes()
	if err := c.w.WritePacket(gopacket.CaptureInfo{Timestamp: c.base.Add(at), CaptureLength: len(data), Length: len(data)}, data); err != nil {
		c.t.Fatal(err)
	}
}

func (c *dnsReplayCapture) ethernet() *layers.Ethernet {
	return &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
}

func (c *dnsReplayCapture) dns(at time.Duration, client, server string, id uint16, qr bool, rcode layers.DNSResponseCode, name, ip string, ttl uint32) {
	c.t.Helper()
	src, dst, sport, dport := client, server, layers.UDPPort(41000), layers.UDPPort(53)
	if qr {
		src, dst, sport, dport = server, client, 53, 41000
	}
	ip4 := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.ParseIP(src).To4(), DstIP: net.ParseIP(dst).To4()}
	udp := &layers.UDP{SrcPort: sport, DstPort: dport}
	if err := udp.SetNetworkLayerForChecksum(ip4); err != nil {
		c.t.Fatal(err)
	}
	dns := &layers.DNS{ID: id, QR: qr, RD: true, RA: qr, ResponseCode: rcode, Questions: []layers.DNSQuestion{{Name: []byte(name), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
	if qr && rcode == layers.DNSResponseCodeNoErr && ip != "" {
		dns.Answers = []layers.DNSResourceRecord{{Name: []byte(name), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: ttl, IP: net.ParseIP(ip).To4()}}
	}
	c.write(at, c.ethernet(), ip4, udp, dns)
}

func (c *dnsReplayCapture) tcp(at time.Duration, src, dst string, sport, dport uint16, syn, ack bool) {
	c.t.Helper()
	ip4 := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.ParseIP(src).To4(), DstIP: net.ParseIP(dst).To4()}
	tcp := &layers.TCP{SrcPort: layers.TCPPort(sport), DstPort: layers.TCPPort(dport), Seq: 1000, SYN: syn, ACK: ack, Window: 65535}
	if err := tcp.SetNetworkLayerForChecksum(ip4); err != nil {
		c.t.Fatal(err)
	}
	c.write(at, c.ethernet(), ip4, tcp)
}

func dnsReplayConfig(t *testing.T, input string, snapshots uint64, numerical bool) Config {
	t.Helper()
	dc := config.DefaultConfig.Clone()
	dc.Out, dc.Source, dc.Quiet, dc.IncludeDecoders = t.TempDir(), input, true, "Ethernet,IPv4,TCP,UDP,DNS,Connection"
	cfg := Config{DNSResolutionContext: true, Workers: 2, PacketBufferSize: 100, BaseLayer: layers.LayerTypeEthernet, DecodeOptions: gopacket.Default, DecoderConfig: dc, ResolverConfig: resolvers.Config{}, NoPrompt: true, NoSignalHandling: true, OutDirPermission: 0700, ConnectionSnapshotPackets: snapshots, ReassembleConnections: true}
	if numerical {
		dc.ObservationProfile = "numerical"
		dc.IncludeDecoders = "Connection,DNS"
		dc.ProtocolEvidence = true
		cfg.ConnectionSnapshotPackets = snapshots
	}
	return cfg
}

func tcpRows(rows []*types.Connection, dst string) []*types.Connection {
	var out []*types.Connection
	for _, row := range rows {
		if row.TransportProto == "TCP" && (dst == "" || row.DstIP == dst || row.SrcIP == dst) {
			out = append(out, row)
		}
	}
	return out
}

func TestCausalDNSContextOnEOCAndScheduledSnapshots(t *testing.T) {
	cap := newDNSReplayCapture(t)
	cap.dns(0, "192.0.2.10", "192.0.2.53", 7, false, layers.DNSResponseCodeNoErr, "c2.example", "", 0)
	cap.dns(10*time.Millisecond, "192.0.2.10", "192.0.2.53", 7, true, layers.DNSResponseCodeNoErr, "c2.example", "198.51.100.20", 60)
	cap.tcp(20*time.Millisecond, "192.0.2.10", "198.51.100.20", 40000, 443, true, false)
	cap.tcp(30*time.Millisecond, "198.51.100.20", "192.0.2.10", 443, 40000, true, true)
	cap.tcp(40*time.Millisecond, "192.0.2.10", "198.51.100.20", 40000, 443, false, true)

	for _, snapshots := range []uint64{0, 1} {
		t.Run(map[uint64]string{0: "eoc", 1: "scheduled"}[snapshots], func(t *testing.T) {
			packet.ResetConnections()
			rows := tcpRows(collectConnections(t, dnsReplayConfig(t, cap.path, snapshots, false), cap.path), "198.51.100.20")
			if len(rows) == 0 {
				t.Fatal("no TCP connection rows")
			}
			for i, row := range rows {
				if row.DNSResolutionState != "resolved" || row.DNSResolvedName != "c2.example" {
					t.Fatalf("row %d DNS stamp: state=%q name=%q", i, row.DNSResolutionState, row.DNSResolvedName)
				}
				if row.DNSContext == nil || !row.DNSContext.HasPriorDNS || row.DNSContext.ResolvedTTL != 60 || row.DNSContext.DNSTTLBucket != 2 || row.DNSContext.DNSQNameEntropy != dnsaudit.QueryNameEntropy("c2.example") {
					t.Fatalf("row %d DNSContext: %+v", i, row.DNSContext)
				}
			}
		})
	}
}

func TestCausalDNSContextDoesNotLeakFutureAnswersOrNXDOMAIN(t *testing.T) {
	cap := newDNSReplayCapture(t)
	// Direct-to-IP connection starts before any matching DNS answer.
	cap.tcp(0, "192.0.2.10", "198.51.100.20", 40000, 443, true, false)
	cap.tcp(10*time.Millisecond, "198.51.100.20", "192.0.2.10", 443, 40000, true, true)
	cap.dns(20*time.Millisecond, "192.0.2.10", "192.0.2.53", 11, false, layers.DNSResponseCodeNoErr, "late.example", "", 0)
	cap.dns(30*time.Millisecond, "192.0.2.10", "192.0.2.53", 11, true, layers.DNSResponseCodeNoErr, "late.example", "198.51.100.20", 60)
	cap.dns(40*time.Millisecond, "192.0.2.10", "192.0.2.53", 12, false, layers.DNSResponseCodeNoErr, "missing.test", "", 0)
	cap.dns(50*time.Millisecond, "192.0.2.10", "192.0.2.53", 12, true, layers.DNSResponseCodeNXDomain, "missing.test", "", 0)
	cap.tcp(60*time.Millisecond, "192.0.2.10", "198.51.100.20", 40000, 443, false, true)

	packet.ResetConnections()
	rows := tcpRows(collectConnections(t, dnsReplayConfig(t, cap.path, 1, false), cap.path), "198.51.100.20")
	if len(rows) < 2 {
		t.Fatalf("want initial and later snapshots, got %d", len(rows))
	}
	first := rows[0]
	if first.Checkpoint == nil || first.Checkpoint.Reason != "initial" {
		t.Fatalf("first row checkpoint: %+v", first.Checkpoint)
	}
	if first.DNSResolutionState == "resolved" || first.DNSResolvedName != "" || first.DNSContext == nil || first.DNSContext.HasPriorDNS {
		t.Fatalf("future DNS leaked into initial snapshot: state=%q name=%q ctx=%+v", first.DNSResolutionState, first.DNSResolvedName, first.DNSContext)
	}
	if first.DNSContext.NXDomainHost300S != 0 {
		t.Fatalf("future NXDOMAIN leaked into initial snapshot: %d", first.DNSContext.NXDomainHost300S)
	}
	last := rows[len(rows)-1]
	if last.DNSContext == nil || last.DNSContext.NXDomainHost300S != 1 {
		t.Fatalf("later snapshot missing causal NXDOMAIN count: %+v", last.DNSContext)
	}

	// The 300s window must drop the earlier NXDOMAIN on a later snapshot.
	late := newDNSReplayCapture(t)
	late.dns(0, "192.0.2.10", "192.0.2.53", 12, false, layers.DNSResponseCodeNoErr, "missing.test", "", 0)
	late.dns(10*time.Millisecond, "192.0.2.10", "192.0.2.53", 12, true, layers.DNSResponseCodeNXDomain, "missing.test", "", 0)
	late.tcp(20*time.Millisecond, "192.0.2.10", "198.51.100.20", 40000, 443, true, false)
	late.tcp(301*time.Second, "198.51.100.20", "192.0.2.10", 443, 40000, true, true)
	packet.ResetConnections()
	windowRows := tcpRows(collectConnections(t, dnsReplayConfig(t, late.path, 1, false), late.path), "198.51.100.20")
	if len(windowRows) < 2 {
		t.Fatalf("want snapshots across the 300s window, got %d", len(windowRows))
	}
	if windowRows[0].DNSContext == nil || windowRows[0].DNSContext.NXDomainHost300S != 1 {
		t.Fatalf("early snapshot NXDOMAIN count: %+v", windowRows[0].DNSContext)
	}
	if windowRows[len(windowRows)-1].DNSContext == nil || windowRows[len(windowRows)-1].DNSContext.NXDomainHost300S != 0 {
		t.Fatalf("NXDOMAIN older than 300s still counted: %+v", windowRows[len(windowRows)-1].DNSContext)
	}
}

func TestNumericalProfileKeepsDNSContextSignals(t *testing.T) {
	cap := newDNSReplayCapture(t)
	cap.dns(0, "192.0.2.10", "192.0.2.53", 7, false, layers.DNSResponseCodeNoErr, "c2.example", "", 0)
	cap.dns(10*time.Millisecond, "192.0.2.10", "192.0.2.53", 7, true, layers.DNSResponseCodeNoErr, "c2.example", "198.51.100.20", 60)
	cap.tcp(20*time.Millisecond, "192.0.2.10", "198.51.100.20", 40000, 443, true, false)
	cap.tcp(30*time.Millisecond, "198.51.100.20", "192.0.2.10", 443, 40000, true, true)

	packet.ResetConnections()
	cfg := dnsReplayConfig(t, cap.path, 1, true)
	cfg.DNSResolutionContext = false
	rows := collectConnections(t, cfg, cap.path)
	found := false
	for _, row := range rows {
		if row.TransportProto != "TCP" {
			continue
		}
		found = true
		if row.DNSResolvedName != "" || row.DNSResolutionState != "" {
			t.Fatalf("numerical profile retained DNS names: %+v", row)
		}
		if row.DNSContext == nil || !row.DNSContext.HasPriorDNS || row.DNSContext.ResolvedTTL != 60 || row.DNSContext.DNSQNameEntropy == 0 {
			t.Fatalf("numerical profile dropped DNSContext: %+v", row.DNSContext)
		}
	}
	if !found {
		t.Fatal("no numerical TCP rows")
	}
}
