package collector

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/dreadl0ck/netcap/internal/linkaudit"
	"github.com/dreadl0ck/netcap/types"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

func wanEthernet(ip []byte) []byte {
	return append([]byte{2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0}, ip...)
}

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func wanIPv6UDP(t *testing.T) []byte {
	t.Helper()
	ip := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolUDP, SrcIP: net.ParseIP("2001:db8::1"), DstIP: net.ParseIP("2001:db8::2")}
	udp := &layers.UDP{SrcPort: 40000, DstPort: 40001}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, udp, gopacket.Payload("ipv6")); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// Layouts follow the Wireshark dissectors for each DLT (packet-clip.c,
// packet-enc.c, packet-epon.c, packet-gfp.c, packet-ax25-kiss.c,
// packet-ebhscr.c, packet-juniper.c, packet-fr.c). D2-13: these captures
// were reported unsupported although most frames carry IP.
func TestWANLinksDecodeNetworkLayer(t *testing.T) {
	ip := rawPacketFixture(t, false, 64)[14:]
	ip6 := wanIPv6UDP(t)
	eth := wanEthernet(ip)
	ebhscrHeader := func(fcsStripped bool) []byte {
		h := make([]byte, 32)
		h[0] = 0x50
		if fcsStripped {
			binary.BigEndian.PutUint64(h[24:], 0x0000000400000000)
		}
		return h
	}
	gfp := func(pli int, typ []byte, rest ...[]byte) []byte {
		return cat([]byte{byte(pli >> 8), byte(pli), 0xaa, 0xbb}, typ, []byte{0xcc, 0xdd}, cat(rest...))
	}
	for _, tc := range []struct {
		name  string
		lt    layers.LinkType
		data  []byte
		layer gopacket.LayerType
	}{
		{"clip-raw-ipv4", 106, ip, layers.LayerTypeIPv4},
		{"clip-raw-ipv6", 106, ip6, layers.LayerTypeIPv6},
		{"clip-llc-snap", 106, cat([]byte{0xaa, 0xaa, 3, 0, 0, 0, 8, 0}, ip), layers.LayerTypeIPv4},
		{"enc-little-endian", 109, cat([]byte{2, 0, 0, 0, 0, 0, 0x10, 0, 0, 8, 0, 0}, ip), layers.LayerTypeIPv4},
		{"enc-big-endian", 109, cat([]byte{0, 0, 0, 2, 0, 0, 0x10, 1, 0, 0, 0x0c, 0}, ip), layers.LayerTypeIPv4},
		{"enc-ipv6-darwin", 109, cat([]byte{30, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0}, ip6), layers.LayerTypeIPv6},
		{"epon-8-byte-preamble", 259, cat([]byte{0x55, 0x55, 0xd5, 0x55, 0x55, 0, 1, 0x96}, eth), layers.LayerTypeIPv4},
		{"epon-7-byte-preamble", 259, cat([]byte{0x55, 0xd5, 0x55, 0x55, 0x12, 0x34, 0xeb}, eth), layers.LayerTypeIPv4},
		{"epon-6-byte-preamble", 259, cat([]byte{0xd5, 0x55, 0x55, 0xff, 0xff, 0x23}, eth), layers.LayerTypeIPv4},
		{"gfp-ipv4", 171, gfp(4+len(ip), []byte{0x00, 0x10}, ip), layers.LayerTypeIPv4},
		{"gfp-ipv6", 171, gfp(4+len(ip6), []byte{0x00, 0x11}, ip6), layers.LayerTypeIPv6},
		{"gfp-ethernet-linear-ext-pfcs", 171, gfp(4+4+len(eth)+4, []byte{0x11, 0x01}, []byte{1, 0, 0xee, 0xee}, eth, []byte{9, 9, 9, 9}), layers.LayerTypeIPv4},
		{"gfp-ppp", 171, gfp(4+4+len(ip), []byte{0x00, 0x02}, []byte{0xff, 0x03, 0x00, 0x21}, ip), layers.LayerTypeIPv4},
		{"gfp-mpls", 171, gfp(4+4+len(ip), []byte{0x00, 0x0d}, []byte{0, 0, 0x41, 0x40}, ip), layers.LayerTypeMPLS},
		{"ebhscr-ethernet-fcs", 279, cat(ebhscrHeader(false), eth, []byte{1, 2, 3, 4}), layers.LayerTypeIPv4},
		{"ebhscr-ethernet-no-fcs", 279, cat(ebhscrHeader(true), eth), layers.LayerTypeIPv4},
		{"juniper-fr-extensions", 180, cat([]byte{'M', 'G', 'C', 0x80, 0, 3, 1, 1, 0}, []byte{0x04, 0x01, 0x03, 0xcc}, ip), layers.LayerTypeIPv4},
		{"juniper-no-l2-ipv6", 180, cat([]byte{'M', 'G', 'C', 0x02, 6, 0, 0, 0}, ip6), layers.LayerTypeIPv6},
		{"fr-rfc2427-ipv4", 107, cat([]byte{0x04, 0x01, 0x03, 0xcc}, ip), layers.LayerTypeIPv4},
		{"fr-rfc2427-padding", 107, cat([]byte{0x04, 0x21, 0x03, 0x00, 0xcc}, ip), layers.LayerTypeIPv4},
		{"fr-rfc2427-ipv6", 107, cat([]byte{0xfe, 0xff, 0x03, 0x8e}, ip6), layers.LayerTypeIPv6},
		{"fr-snap-routed", 107, cat([]byte{0x04, 0x11, 0x03, 0x80, 0, 0, 0, 8, 0}, ip), layers.LayerTypeIPv4},
		{"fr-snap-bridged", 107, cat([]byte{0x04, 0x11, 0x03, 0x80, 0x00, 0x80, 0xc2, 0, 7}, eth), layers.LayerTypeIPv4},
		{"fr-ppp", 107, cat([]byte{0x04, 0x31, 0x03, 0xcf, 0x00, 0x21}, ip), layers.LayerTypeIPv4},
		{"fr-cisco", 107, cat([]byte{0x04, 0x61, 0x08, 0x00}, ip), layers.LayerTypeIPv4},
		{"fr-bridged-ethernet", 107, cat([]byte{0x04, 0x71, 0x06, 0x11, 0x22, 0x33, 0x44, 0x55, 2, 0, 0, 0, 0, 1, 8, 0}, ip), layers.LayerTypeIPv4},
		{"fr-three-octet-address", 107, cat([]byte{0x10, 0x80, 0xd1, 0x03, 0xcc}, ip), layers.LayerTypeIPv4},
		{"fr-four-octet-address", 107, cat([]byte{0x00, 0xd0, 0x5e, 0x35, 0x03, 0xcc}, ip), layers.LayerTypeIPv4},
		{"fr-supervisory-control", 107, cat([]byte{0x04, 0x91, 0x01, 0x00, 0xcc}, ip), layers.LayerTypeIPv4},
		{"fr-one-octet-address", 107, cat([]byte{0x01, 0x03, 0xcc}, ip), layers.LayerTypeIPv4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := inputDecode(tc.data, tc.lt, binary.LittleEndian)
			if p.Layer(linkaudit.LayerLinkFrame) == nil || p.Layer(tc.layer) == nil {
				t.Fatalf("missing link frame or %v: %v", tc.layer, p)
			}
			if failure := p.ErrorLayer(); failure != nil {
				var le *captureLinkError
				if errors.As(failure.Error(), &le) {
					t.Fatalf("link error: %v", failure)
				}
			}
			if tc.layer != layers.LayerTypeMPLS && p.TransportLayer() == nil {
				t.Fatalf("transport not decoded: %v", p)
			}
			if !bytes.Equal(p.Data(), tc.data) {
				t.Fatal("link adapter changed evidence")
			}
		})
	}
}

// Valid link headers without a decodable payload stay opaque link frames.
func TestWANLinksKeepOpaquePayloads(t *testing.T) {
	for _, tc := range []struct {
		name     string
		lt       layers.LinkType
		data     []byte
		protocol string
	}{
		{"fr-q933", 107, []byte{0x02, 0x01, 0x03, 0x08, 0x00, 0x75, 0x51}, "Frame Relay"},
		{"fr-lapf-dlci0", 107, []byte{0x00, 0x01, 0x00, 0x00, 0x08, 0x00, 0x75}, "Frame Relay"},
		{"fr-xid", 107, []byte{0x04, 0x51, 0xaf, 0x82, 0x80, 0x00}, "Frame Relay"},
		{"fr-esis", 107, []byte{0x04, 0xb1, 0x03, 0x82, 0x0a, 0x01}, "Frame Relay"},
		{"fr-unknown", 107, []byte{0x04, 0x81, 0x06, 0x11, 0x78, 0x79, 0x7a}, "Frame Relay"},
		{"epon-encrypted", 259, []byte{0x55, 0x55, 0xd5, 0x55, 0x56, 0, 5, 0x20, 1, 2, 3}, "EPON"},
		{"gfp-idle", 171, []byte{0, 0, 0, 0}, "GFP-F"},
		{"gfp-transparent", 170, []byte{0, 8, 0, 0, 0x00, 0x06, 0, 0, 1, 2, 3, 4}, "GFP-T"},
		{"kiss-txdelay", 202, []byte{0x01, 0x32}, "KISS"},
		{"ebhscr-can", 279, append(append(make([]byte, 0, 40), 0x53), make([]byte, 39)...), "EBHSCR"},
		{"enc-unknown-family", 109, []byte{9, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 2}, "OpenBSD ENC"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := inputDecode(tc.data, tc.lt, binary.LittleEndian)
			if p.ErrorLayer() != nil {
				t.Fatalf("unexpected failure: %v", p.ErrorLayer().Error())
			}
			f, ok := p.Layer(linkaudit.LayerLinkFrame).(*linkaudit.LinkFrame)
			if !ok || f.Protocol != tc.protocol || f.PayloadProtocol != "opaque" {
				t.Fatalf("want opaque %s frame, got %+v", tc.protocol, f)
			}
			if p.NetworkLayer() != nil {
				t.Fatal("opaque payload produced network evidence")
			}
		})
	}
}

func TestWANLinksRejectMalformedHeaders(t *testing.T) {
	for _, tc := range []struct {
		name string
		lt   layers.LinkType
		data []byte
	}{
		{"enc-short", 109, []byte{2, 0, 0}},
		{"epon-no-delimiter", 259, []byte{0x55, 0x55, 0x55, 0x55, 0x55, 0, 1, 0}},
		{"epon-truncated", 259, []byte{0x55, 0x55, 0xd5, 0x55}},
		{"gfp-short", 171, []byte{0, 8}},
		{"gfp-type-truncated", 171, []byte{0, 8, 0, 0, 0}},
		{"kiss-empty", 202, nil},
		{"kiss-ack-truncated", 202, []byte{0x0c, 1}},
		{"ebhscr-short", 279, make([]byte, 31)},
		{"juniper-magic", 180, []byte{'X', 'G', 'C', 0, 0x04, 0x01, 0x03, 0xcc}},
		{"juniper-extensions-exceed", 180, []byte{'M', 'G', 'C', 0x80, 0, 40}},
		{"fr-address-truncated", 107, []byte{0x04}},
		{"fr-address-unterminated", 107, []byte{0x04, 0x10, 0x2a, 0x14}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := tc.data
			if len(data) == 0 {
				data = []byte{}
			}
			p := inputDecode(data, tc.lt, binary.LittleEndian)
			var le *captureLinkError
			if failure := p.ErrorLayer(); failure == nil || !errors.As(failure.Error(), &le) || le.Unsupported {
				t.Fatalf("want a malformed-link error, got %v", p.ErrorLayer())
			}
			if p.NetworkLayer() != nil {
				t.Fatal("malformed wrapper emitted network evidence")
			}
		})
	}
}

// KISS data frames reuse the AX.25 decoder; the KISS byte stays in the
// frame header so reconstruction finds the control field.
func TestKISSDataFrameIsAX25(t *testing.T) {
	ax25 := []byte{0x9c, 0x94, 0x6e, 0xa0, 0x40, 0x40, 0xe0, 0x9c, 0x6e, 0x98, 0x8a, 0x9a, 0x40, 0x61, 0x03, 0xf0, 'h', 'i'}
	for _, tc := range []struct {
		prefix  []byte
		control string
	}{{[]byte{0x10}, "15"}, {[]byte{0x0c, 0x12, 0x34}, "17"}} {
		data := cat(tc.prefix, ax25)
		p := inputDecode(data, 202, binary.LittleEndian)
		f, ok := p.Layer(linkaudit.LayerLinkFrame).(*linkaudit.LinkFrame)
		if p.ErrorLayer() != nil || !ok || f.Type != 3 || f.Source != "N7LEM" || f.Destination != "NJ7P" {
			t.Fatalf("KISS data frame not decoded as AX.25: %+v %v", f, p.ErrorLayer())
		}
		if f.Fields["control_offset"] != tc.control || !bytes.Equal(f.Header, data[:len(f.Header)]) {
			t.Fatalf("control offset %s, want %s relative to the KISS frame", f.Fields["control_offset"], tc.control)
		}
		if f.Fields["pid"] != "0xf0" {
			t.Fatal("AX.25 fields lost")
		}
	}
}

func TestCHDLCUnknownProtocolIsPayload(t *testing.T) {
	for _, protocol := range [][]byte{{0x80, 0x35}, {0xfe, 0xfe}, {0x80, 0x38}, {0x12, 0x34}} {
		data := cat([]byte{0x0f, 0}, protocol, []byte{1, 2, 3, 4})
		p := inputDecode(data, 104, binary.LittleEndian)
		if p.ErrorLayer() != nil || p.Layer(layerCHDLC) == nil || p.Layer(gopacket.LayerTypePayload) == nil {
			t.Fatalf("protocol %x: %v", protocol, p)
		}
	}
}

// A capture of one of these link types is complete, not unsupported (rc 3).
func TestWANCaptureIsComplete(t *testing.T) {
	order := binary.LittleEndian
	ip := rawPacketFixture(t, false, 64)[14:]
	for _, tc := range []struct {
		lt            layers.LinkType
		frame, opaque []byte
	}{
		{107, cat([]byte{0x04, 0x01, 0x03, 0xcc}, ip), []byte{0x02, 0x01, 0x03, 0x08}},
		{109, cat([]byte{2, 0, 0, 0, 0, 0, 0x10, 0, 0, 8, 0, 0}, ip), []byte{9, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 7}},
		{106, ip, []byte{0x81, 1, 2}},
	} {
		root := t.TempDir()
		input := inputPCAPHeader(order, false, 65535, tc.lt)
		input = append(input, inputPCAPRecord(order, 123, 0, uint32(len(tc.frame)), uint32(len(tc.frame)), tc.frame)...)
		input = append(input, inputPCAPRecord(order, 124, 0, uint32(len(tc.opaque)), uint32(len(tc.opaque)), tc.opaque)...)
		path := filepath.Join(root, "wan.pcap")
		if err := os.WriteFile(path, input, 0600); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(root, "out")
		runInputRepro(t, path, out, 1)
		var report CaptureInputReport
		readInputJSON(t, filepath.Join(out, "capture-input.json"), &report)
		if report.Status != "complete" || report.Unsupported != 0 || report.LinkErrors != 0 {
			t.Fatalf("link %d: %+v", tc.lt, report)
		}
		if udp := bookRecords(t, out, "UDP", func() *types.UDP { return &types.UDP{} }); len(udp) != 1 {
			t.Fatalf("link %d: UDP records %d, want 1", tc.lt, len(udp))
		}
	}
}
