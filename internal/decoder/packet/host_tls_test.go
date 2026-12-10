package packet

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"slices"
	"sort"
	"testing"
	"time"

	"github.com/dreadl0ck/tlsx"
	"github.com/gogo/protobuf/proto"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/dreadl0ck/netcap/internal/aggregate"
	decoderconfig "github.com/dreadl0ck/netcap/internal/decoder/config"
	"github.com/dreadl0ck/netcap/internal/decoder/tlshello"
	"github.com/dreadl0ck/netcap/internal/dpi"
	"github.com/dreadl0ck/netcap/internal/ja4plusadapter"
	"github.com/dreadl0ck/netcap/types"
)

// clientHelloRecord returns the TLS record of a real ClientHello.
func clientHelloRecord(t *testing.T, serverName string) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer server.Close()
	go func() {
		defer client.Close()
		_ = tls.Client(client, &tls.Config{ServerName: serverName, InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}}).Handshake()
	}()
	header := make([]byte, 5)
	if _, err := io.ReadFull(server, header); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, int(header[3])<<8|int(header[4]))
	if _, err := io.ReadFull(server, body); err != nil {
		t.Fatal(err)
	}
	return append(header, body...)
}

// serverHelloRecord returns a TLS 1.2 ServerHello with an ALPN extension.
func serverHelloRecord() []byte {
	alpn := []byte{0x00, 0x10, 0x00, 0x0b, 0x00, 0x09, 0x08, 'h', 't', 't', 'p', '/', '1', '.', '1'}
	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00, 0xc0, 0x2f, 0x00, byte(len(alpn)>>8), byte(len(alpn)))
	body = append(body, alpn...)
	handshake := append([]byte{0x02, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{0x16, 0x03, 0x03, byte(len(handshake) >> 8), byte(len(handshake))}, handshake...)
}

type tlsFlow struct {
	src, dst       string
	sport, dport   layers.TCPPort
	syn, ack, push bool
	payload        []byte
}

func tlsFlowPackets(t *testing.T, flows []tlsFlow) []gopacket.Packet {
	t.Helper()
	packets := make([]gopacket.Packet, len(flows))
	for i, f := range flows {
		eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0x02, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{0x02, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.ParseIP(f.src).To4(), DstIP: net.ParseIP(f.dst).To4()}
		tcp := &layers.TCP{SrcPort: f.sport, DstPort: f.dport, Seq: 1000 + uint32(i), SYN: f.syn, ACK: f.ack, PSH: f.push, Window: 65535}
		if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
			t.Fatal(err)
		}
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, tcp, gopacket.Payload(f.payload)); err != nil {
			t.Fatal(err)
		}
		p := gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.DecodeOptions{Lazy: false})
		if err := p.ErrorLayer(); err != nil {
			t.Fatal(err.Error())
		}
		p.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: time.Unix(1700000000+int64(i), 0), CaptureLength: len(buf.Bytes()), Length: len(buf.Bytes())}
		packets[i] = p
	}
	return packets
}

// runHostDecoder feeds the packets through the Host decoder, in memory or
// against an aggregate store, and returns the records by address.
func runHostDecoder(t *testing.T, packets []gopacket.Packet, store *aggregate.Store) map[string]*types.Host {
	t.Helper()
	if dpi.IsEnabled() {
		t.Fatal("host attribution fixtures require DPI to be disabled")
	}
	previous, previousInstance := conf, decoderconfig.Instance
	conf = &decoderconfig.Config{Quiet: true}
	decoderconfig.Instance = conf
	defer func() {
		conf.AggregateStore = nil
		ResetHosts()
		conf, decoderconfig.Instance = previous, previousInstance
	}()
	ResetHosts()
	conf.AggregateStore = store
	w := &hostTestWriter{}
	for _, p := range packets {
		hostDecoder.Handler(p)
	}
	if err := hostDecoder.DeInit(&Decoder{Writer: w}); err != nil {
		t.Fatal(err)
	}
	out := map[string]*types.Host{}
	for _, host := range w.records {
		out[host.Addr] = host
	}
	return out
}

func TestTLSHelloIsCreditedToTheSenderOnly(t *testing.T) {
	hello := clientHelloRecord(t, "example.test")
	reply := serverHelloRecord()
	const client, server, other = "10.0.0.5", "198.51.100.7", "203.0.113.9"
	// Hosts are created by a hello in the first two scenarios (as sender or as
	// receiver), and already exist in the third.
	scenarios := map[string][]tlsFlow{
		"hello first": {
			{src: client, dst: server, sport: 50000, dport: 443, ack: true, push: true, payload: hello},
			{src: server, dst: client, sport: 443, dport: 50000, ack: true, push: true, payload: reply},
			{src: client, dst: other, sport: 50001, dport: 443, ack: true, push: true, payload: hello},
		},
		"reply first": {
			{src: server, dst: client, sport: 443, dport: 50000, ack: true, push: true, payload: reply},
			{src: client, dst: server, sport: 50000, dport: 443, ack: true, push: true, payload: hello},
			{src: client, dst: other, sport: 50001, dport: 443, ack: true, push: true, payload: hello},
		},
		"known hosts": {
			{src: client, dst: server, sport: 50000, dport: 443, syn: true},
			{src: server, dst: client, sport: 443, dport: 50000, syn: true, ack: true},
			{src: client, dst: other, sport: 50001, dport: 443, syn: true},
			{src: client, dst: server, sport: 50000, dport: 443, ack: true, push: true, payload: hello},
			{src: server, dst: client, sport: 443, dport: 50000, ack: true, push: true, payload: reply},
			{src: client, dst: other, sport: 50001, dport: 443, ack: true, push: true, payload: hello},
		},
	}
	for name, flows := range scenarios {
		packets := tlsFlowPackets(t, flows)
		wantJA4 := tlshello.JA4(tlsx.GetClientHello(packets[slices.IndexFunc(flows, func(f tlsFlow) bool { return bytes.Equal(f.payload, hello) })]))
		check := func(t *testing.T, hosts map[string]*types.Host) {
			t.Helper()
			c := hosts[client]
			if c == nil || !slices.Equal(c.Ja4Fingerprints, []string{wantJA4}) || c.SNIs["example.test"] != 2 || len(c.SNIs) != 1 {
				t.Fatalf("client lost its own fingerprint: %+v", c)
			}
			for _, addr := range []string{server, other} {
				s := hosts[addr]
				if s == nil || len(s.Ja4Fingerprints) != 0 || len(s.SNIs) != 0 {
					t.Fatalf("%s received the client's fingerprint: %+v", addr, s)
				}
			}
			// JA4S exists only in ja4plus builds, and belongs to the sender of the ServerHello.
			wantServer := 0
			if ja4plusadapter.Enabled {
				wantServer = 1
			}
			if len(hosts[server].Ja4SFingerprints) != wantServer || len(c.Ja4SFingerprints) != 0 || len(hosts[other].Ja4SFingerprints) != 0 {
				t.Fatalf("JA4S misattributed: client=%v server=%v other=%v", c.Ja4SFingerprints, hosts[server].Ja4SFingerprints, hosts[other].Ja4SFingerprints)
			}
		}
		t.Run(name, func(t *testing.T) {
			memory := runHostDecoder(t, packets, nil)
			check(t, memory)
			for _, limit := range []int64{1, 2048, 1 << 20} {
				t.Run(fmt.Sprint(limit), func(t *testing.T) {
					store, err := aggregate.Open(t.TempDir(), limit, nil)
					if err != nil {
						t.Fatal(err)
					}
					defer store.Close()
					stored := runHostDecoder(t, packets, store)
					check(t, stored)
					var addrs []string
					for addr := range memory {
						addrs = append(addrs, addr)
					}
					sort.Strings(addrs)
					for _, addr := range addrs {
						if !proto.Equal(stored[addr], memory[addr]) {
							t.Fatalf("stored %s differs from memory\ngot:  %v\nwant: %v", addr, stored[addr], memory[addr])
						}
					}
				})
			}
		})
	}
}
