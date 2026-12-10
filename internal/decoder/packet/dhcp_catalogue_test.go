package packet

import (
	"net"
	"testing"

	decoderutils "github.com/dreadl0ck/netcap/internal/decoder/utils"
	"github.com/dreadl0ck/netcap/types"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

func TestDHCPRequestListNotOuterOptions(t *testing.T) {
	d := &layers.DHCPv4{Operation: layers.DHCPOpRequest, HardwareType: layers.LinkTypeEthernet,
		Options: layers.DHCPOptions{layers.NewDHCPOption(53, []byte{1}), layers.NewDHCPOption(55, []byte{1, 3, 6})}}
	b := gopacket.NewSerializeBuffer()
	if err := d.SerializeTo(b, gopacket.SerializeOptions{FixLengths: true}); err != nil {
		t.Fatal(err)
	}
	p := gopacket.NewPacket(b.Bytes(), layers.LayerTypeDHCPv4, gopacket.Default)
	if got := extractDHCPFingerprint(p); got != "1,3,6" {
		t.Fatalf("PRL: %q", got)
	}
	raw := dhcpv4Decoder.Handler(d, 1).(*types.DHCPv4)
	if raw.Fingerprint != "53,55" {
		t.Fatalf("outer options changed: %q", raw.Fingerprint)
	}
	// DHCPv6 outer option codes never become a v4 catalogue key.
	p = gopacket.NewPacket([]byte{1, 0, 0, 1, 0, 1, 0, 0}, layers.LayerTypeDHCPv6, gopacket.Default)
	if got := extractDHCPFingerprint(p); got != "" {
		t.Fatal(got)
	}
}

func TestDHCPFingerprintCreditsOnlyTheRequestingHost(t *testing.T) {
	packet := func(src, dst string, relay net.IP, op layers.DHCPOp) gopacket.Packet {
		t.Helper()
		ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, SrcIP: net.ParseIP(src).To4(), DstIP: net.ParseIP(dst).To4(), Protocol: layers.IPProtocolUDP}
		udp := &layers.UDP{SrcPort: 68, DstPort: 67}
		if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
			t.Fatal(err)
		}
		dhcp := &layers.DHCPv4{Operation: op, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6, ClientHWAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1}, RelayAgentIP: relay,
			Options: layers.DHCPOptions{layers.NewDHCPOption(53, []byte{3}), layers.NewDHCPOption(55, []byte{1, 3, 6})}}
		b := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
			&layers.Ethernet{SrcMAC: dhcp.ClientHWAddr, DstMAC: net.HardwareAddr{255, 255, 255, 255, 255, 255}, EthernetType: layers.EthernetTypeIPv4}, ip, udp, dhcp); err != nil {
			t.Fatal(err)
		}
		return gopacket.NewPacket(b.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	}
	for _, tc := range []struct {
		name           string
		p              gopacket.Packet
		sender, target string
	}{
		{"renewal: client credited, server not", packet("192.0.2.20", "192.0.2.250", nil, layers.DHCPOpRequest), "1,3,6", ""},
		{"rebinding to broadcast", packet("192.0.2.20", "255.255.255.255", nil, layers.DHCPOpRequest), "1,3,6", ""},
		{"discover from an unconfigured client", packet("0.0.0.0", "255.255.255.255", nil, layers.DHCPOpRequest), "", ""},
		{"relay agent forwarding a client", packet("192.0.2.30", "192.0.2.250", net.ParseIP("192.0.2.30").To4(), layers.DHCPOpRequest), "", ""},
		{"server reply carries no request list", packet("192.0.2.250", "192.0.2.20", nil, layers.DHCPOpReply), "", ""},
	} {
		info := decoderutils.NewPacketInfo(tc.p)
		if got := dhcpFingerprintFor(info, true); got != tc.sender {
			t.Errorf("%s: sender got %q, want %q", tc.name, got, tc.sender)
		}
		if got := dhcpFingerprintFor(info, false); got != tc.target {
			t.Errorf("%s: receiver got %q, want %q", tc.name, got, tc.target)
		}
	}
}
