package collector

import (
	"net"
	"testing"
	"time"

	"github.com/dreadl0ck/netcap/internal/decoder/config"
	"github.com/dreadl0ck/netcap/internal/decoder/packet"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

func flushTestPacket(t *testing.T, octet byte) gopacket.Packet {
	t.Helper()
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(10, 0, 0, octet), DstIP: net.IPv4(192, 0, 2, 10)}
	tcp := &layers.TCP{SrcPort: layers.TCPPort(40000 + int(octet)), DstPort: 80, Seq: 1, ACK: true, Window: 1024}
	if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		&layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, octet}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 0xfe}, EthernetType: layers.EthernetTypeIPv4}, ip, tcp, gopacket.Payload("x")); err != nil {
		t.Fatal(err)
	}
	p := gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	p.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: time.Unix(1700000000, int64(octet)), CaptureLength: len(buf.Bytes()), Length: len(buf.Bytes())}
	return p
}

// Periodic live flushes rewrite only connections that changed since the last one.
func TestPeriodicFlushWritesChangedConnectionsOnly(t *testing.T) {
	c := New(Config{Workers: 1, PacketBufferSize: 1, NoSignalHandling: true, NoPrompt: true, BaseLayer: layers.LayerTypeEthernet,
		DecoderConfig: &config.Config{Out: t.TempDir(), Quiet: true, Proto: true, IncludeDecoders: "Connection", IgnoreDecoderInitErrors: true}})
	if err := c.initLogging(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Stop)
	if err := c.Init(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(packet.ResetConnections)
	var connection packet.DecoderAPI
	for _, d := range c.packetDecoders {
		if d.GetName() == "Connection" {
			connection = d
		}
	}
	if connection == nil {
		t.Fatal("Connection decoder not initialized")
	}
	records := func() int64 { return connection.(interface{ NumRecords() int64 }).NumRecords() }
	decode := func(octets ...byte) {
		for _, octet := range octets {
			if err := connection.Decode(flushTestPacket(t, octet), nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	decode(1, 2, 3)
	c.flushAllDecoders()
	if records() != 3 {
		t.Fatalf("first flush wrote %d", records())
	}
	c.flushAllDecoders()
	c.flushAllDecoders()
	if records() != 3 {
		t.Fatalf("idle flushes rewrote unchanged connections: %d", records())
	}
	decode(2)
	c.flushAllDecoders()
	if records() != 4 {
		t.Fatalf("flush after one update wrote %d, want 4", records())
	}
}
