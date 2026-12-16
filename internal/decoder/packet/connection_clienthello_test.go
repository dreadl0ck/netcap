package packet

import (
	"fmt"
	"net"
	"sort"
	"testing"
	"time"

	"github.com/dreadl0ck/tlsx"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/dreadl0ck/netcap/internal/aggregate"
	"github.com/dreadl0ck/netcap/internal/decoder/tlshello"
	"github.com/dreadl0ck/netcap/types"
)

type helloSegment struct {
	src, dst           string
	sport, dport       layers.TCPPort
	seq, ackn          uint32
	syn, ack, fin, rst bool
	payload            []byte
}

var helloEpoch = time.Unix(1700000000, 0)

// helloSegmentPackets serializes TCP segments over IPv4 or IPv6, one
// millisecond apart.
func helloSegmentPackets(t *testing.T, segments []helloSegment) []gopacket.Packet {
	t.Helper()
	packets := make([]gopacket.Packet, len(segments))
	for i, s := range segments {
		tcp := &layers.TCP{SrcPort: s.sport, DstPort: s.dport, Seq: s.seq, Ack: s.ackn, SYN: s.syn, FIN: s.fin, RST: s.rst, ACK: !s.syn || s.ack, PSH: len(s.payload) > 0, Window: 65535}
		eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0x02, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{0x02, 0, 0, 0, 0, 2}}
		var network gopacket.SerializableLayer
		if src := net.ParseIP(s.src); src.To4() != nil {
			eth.EthernetType = layers.EthernetTypeIPv4
			ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: src.To4(), DstIP: net.ParseIP(s.dst).To4()}
			if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
				t.Fatal(err)
			}
			network = ip
		} else {
			eth.EthernetType = layers.EthernetTypeIPv6
			ip := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolTCP, SrcIP: src, DstIP: net.ParseIP(s.dst)}
			if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
				t.Fatal(err)
			}
			network = ip
		}
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, network, tcp, gopacket.Payload(s.payload)); err != nil {
			t.Fatal(err)
		}
		p := gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
		if err := p.ErrorLayer(); err != nil {
			t.Fatal(err.Error())
		}
		p.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: helloEpoch.Add(time.Duration(i) * time.Millisecond), CaptureLength: len(buf.Bytes()), Length: len(buf.Bytes())}
		packets[i] = p
	}
	return packets
}

func wantClientHelloJA4(t *testing.T, record []byte) string {
	t.Helper()
	var hello tlsx.ClientHello
	if err := hello.Unmarshal(record); err != nil {
		t.Fatal(err)
	}
	return tlshello.JA4(&hello)
}

// runConnections feeds packets through the Connection decoder, in memory or
// against an aggregate store, and returns the final records.
func runConnections(t *testing.T, packets []gopacket.Packet, store *aggregate.Store) []*types.Connection {
	t.Helper()
	conf.AggregateStore = nil
	ResetConnections()
	conf.AggregateStore = store
	defer func() { conf.AggregateStore = nil }()
	w := &connectionTestWriter{}
	for _, p := range packets {
		handlePacket(p)
	}
	if err := connectionDecoder.DeInit(&Decoder{Writer: w}); err != nil {
		t.Fatal(err)
	}
	return w.records
}

// storeModes runs fn without a store and against stores that spill at once,
// spill late and never spill.
func storeModes(t *testing.T, fn func(t *testing.T, store *aggregate.Store)) {
	t.Helper()
	for _, limit := range []int64{0, 1, 2048, 1 << 20} {
		t.Run(fmt.Sprint("store=", limit), func(t *testing.T) {
			var store *aggregate.Store
			if limit > 0 {
				var err error
				if store, err = aggregate.Open(t.TempDir(), limit, nil); err != nil {
					t.Fatal(err)
				}
				defer store.Close()
			}
			fn(t, store)
		})
	}
}

// Post-quantum key shares make browser ClientHellos span two segments; the
// Connection record must still carry their JA4 and SNI (V1623-1).
func TestConnectionJA4FromClientHelloSplitAcrossSegments(t *testing.T) {
	connectionConcurrencySetup(t)
	record := clientHelloRecord(t, "split.example")
	if len(record) <= 1460 {
		t.Fatalf("fixture hello is %d bytes; it must exceed one Ethernet MSS", len(record))
	}
	want := wantClientHelloJA4(t, record)
	const client, server, client6, server6 = "10.0.0.5", "198.51.100.7", "2001:db8::5", "2001:db8:1::7"
	cut := 1448
	c2s := func(seq uint32, payload []byte) helloSegment {
		return helloSegment{src: client, dst: server, sport: 50002, dport: 443, seq: seq, payload: payload}
	}
	ack := helloSegment{src: server, dst: client, sport: 443, dport: 50002, seq: 9000}
	trailing := append(append([]byte(nil), record[cut:]...), 0x14, 0x03, 0x03, 0x00, 0x01, 0x01)
	const wrap = 0xffffff00
	cases := []struct {
		name     string
		segments []helloSegment
		found    bool
	}{
		{"two segments", []helloSegment{c2s(1001, record[:cut]), ack, c2s(1001+uint32(cut), record[cut:])}, true},
		{"three segments", []helloSegment{c2s(1001, record[:5]), c2s(1006, record[5:700]), ack, c2s(1701, record[700:])}, true},
		{"one byte first", []helloSegment{c2s(1001, record[:1]), c2s(1002, record[1:])}, true},
		{"retransmitted first segment", []helloSegment{c2s(1001, record[:cut]), c2s(1001, record[:cut]), c2s(1001+uint32(cut), record[cut:])}, true},
		{"coalesced retransmission", []helloSegment{c2s(1001, record[:cut]), c2s(1001, record)}, true},
		{"overlapping retransmission", []helloSegment{c2s(1001, record[:cut]), c2s(1001+uint32(cut)-100, record[cut-100:])}, true},
		{"sequence wrap", []helloSegment{c2s(wrap, record[:cut]), c2s(wrap+uint32(cut), record[cut:])}, true},
		{"data in SYN", []helloSegment{{src: client, dst: server, sport: 50002, dport: 443, seq: 5000, syn: true, payload: record[:cut]}, c2s(5001+uint32(cut), record[cut:])}, true},
		{"record follows hello", []helloSegment{c2s(1001, record[:cut]), c2s(1001+uint32(cut), trailing)}, true},
		{"server seen first", []helloSegment{{src: server, dst: client, sport: 443, dport: 50002, seq: 8999, syn: true, ack: true}, c2s(1001, record[:cut]), c2s(1001+uint32(cut), record[cut:])}, true},
		{"IPv6", []helloSegment{{src: client6, dst: server6, sport: 50002, dport: 443, seq: 1001, payload: record[:cut]}, {src: client6, dst: server6, sport: 50002, dport: 443, seq: 1001 + uint32(cut), payload: record[cut:]}}, true},
		{"gap", []helloSegment{c2s(1001, record[:cut]), c2s(1101+uint32(cut), record[cut:])}, false},
		{"reordered", []helloSegment{c2s(1001+uint32(cut), record[cut:]), c2s(1001, record[:cut])}, false},
		{"closed mid hello", []helloSegment{{src: client, dst: server, sport: 50002, dport: 443, seq: 1001, fin: true, payload: record[:cut]}, c2s(1002+uint32(cut), record[cut:])}, false},
		{"reset mid hello", []helloSegment{c2s(1001, record[:cut]), {src: server, dst: client, sport: 443, dport: 50002, seq: 9000, rst: true}, c2s(1001+uint32(cut), record[cut:])}, false},
		{"first segment only", []helloSegment{c2s(1001, record[:cut]), ack}, false},
	}
	for _, c := range cases {
		packets := helloSegmentPackets(t, c.segments)
		t.Run(c.name, func(t *testing.T) {
			storeModes(t, func(t *testing.T, store *aggregate.Store) {
				records := runConnections(t, packets, store)
				if len(records) != 1 {
					t.Fatalf("records=%d, want 1", len(records))
				}
				got := records[0]
				if !c.found {
					if got.Ja4 != "" || got.Sni != "" {
						t.Fatalf("Ja4=%q Sni=%q from an incomplete hello", got.Ja4, got.Sni)
					}
					return
				}
				if got.Ja4 != want || got.Sni != "split.example" {
					t.Fatalf("Ja4=%q Sni=%q, want %q and split.example", got.Ja4, got.Sni, want)
				}
			})
		})
	}
}

// The first hello wins in both build variants: a later hello, such as the one
// after a HelloRetryRequest, does not replace it.
func TestConnectionKeepsTheFirstClientHello(t *testing.T) {
	connectionConcurrencySetup(t)
	first, second := clientHelloRecord(t, ""), clientHelloRecord(t, "second.example")
	packets := helloSegmentPackets(t, []helloSegment{
		{src: "10.0.0.5", dst: "198.51.100.7", sport: 50002, dport: 443, seq: 1001, payload: first},
		{src: "10.0.0.5", dst: "198.51.100.7", sport: 50002, dport: 443, seq: 1001 + uint32(len(first)), payload: second},
	})
	storeModes(t, func(t *testing.T, store *aggregate.Store) {
		records := runConnections(t, packets, store)
		if len(records) != 1 || records[0].Ja4 != wantClientHelloJA4(t, first) || records[0].Sni != "" {
			t.Fatalf("records %v", records)
		}
	})
}

// tlsx accepts a hello cut after its compression methods and parses bytes past
// the handshake message; the record length must bound both.
func TestSegmentClientHelloNeedsTheWholeRecord(t *testing.T) {
	record := clientHelloRecord(t, "bounded.example")
	want := wantClientHelloJA4(t, record)
	sessionID := int(record[9+2+32])
	at := 9 + 2 + 32 + 1 + sessionID
	ciphers := int(record[at])<<8 | int(record[at+1])
	at += 2 + ciphers
	cut := at + 1 + int(record[at])
	var lenient tlsx.ClientHello
	if err := lenient.Unmarshal(record[:cut]); err != nil {
		t.Fatalf("tlsx no longer accepts a truncated hello (%v); this test documents why the record length is checked", err)
	}
	if hello := segmentClientHello(record[:cut]); hello != nil {
		t.Fatal("a truncated hello was parsed")
	}
	trailing := append(append([]byte(nil), record...), 0x14, 0x03, 0x03, 0x00, 0x01, 0x01)
	if hello := segmentClientHello(trailing); hello == nil || tlshello.JA4(hello) != want {
		t.Fatal("bytes after the record changed the hello")
	}
	fragmented := append([]byte(nil), record...)
	fragmented[3], fragmented[4] = 0, 64 // handshake message longer than its record
	if _, ok := clientHelloRecordLen(fragmented); ok {
		t.Fatal("a hello fragmented over records was accepted")
	}
	for _, prefix := range [][]byte{{22}, {22, 3}, {22, 3, 1, 2, 0}, {22, 3, 1, 2, 0, 1}} {
		if need, ok := clientHelloRecordLen(prefix); !ok || need != 0 {
			t.Fatalf("prefix %x: need=%d ok=%v", prefix, need, ok)
		}
	}
	for _, prefix := range [][]byte{{23}, {22, 2}, {22, 3, 1, 2, 0, 2}} {
		if _, ok := clientHelloRecordLen(prefix); ok {
			t.Fatalf("prefix %x accepted", prefix)
		}
	}
}

func TestConnectionStorageRoundTripsHelloAssembly(t *testing.T) {
	connectionConcurrencySetup(t)
	p := connectionBenchmarkPackets(t, 1)[0]
	c := makeConnection(p, connectionID{Tuple: "test", IPProtocol: 6}, p.LinkLayer(), p.NetworkLayer(), p.TransportLayer(), 0)
	c.hello = &helloAssembly{buf: []byte{22, 3, 1, 6, 0, 1, 0}, next: 0xfffffff0, senderIP: "2001:db8::5", senderPort: "50002", started: 1700000000123456789}
	wire, err := marshalConnection(c)
	if err != nil {
		t.Fatal(err)
	}
	other, err := unmarshalConnection(wire)
	if err != nil {
		t.Fatal(err)
	}
	if a := other.hello; a == nil || string(a.buf) != string(c.hello.buf) || a.next != c.hello.next || a.senderIP != c.hello.senderIP || a.senderPort != c.hello.senderPort || a.started != c.hello.started || other.helloDone {
		t.Fatalf("assembly %+v", other.hello)
	}
	for i := range wire {
		if _, err = unmarshalConnection(wire[:i]); err == nil {
			t.Fatalf("truncated state accepted at %d", i)
		}
	}
	c.hello, c.helloDone = nil, true
	if wire, err = marshalConnection(c); err != nil {
		t.Fatal(err)
	}
	if other, err = unmarshalConnection(wire); err != nil || other.hello != nil || !other.helloDone {
		t.Fatalf("done flag: %+v %v", other, err)
	}
	for _, bad := range [][]byte{make([]byte, 12), append(make([]byte, 12), 9, 'x'), append(make([]byte, 12), 0, 0)} {
		if _, err = unmarshalHelloAssembly(bad); err == nil {
			t.Fatalf("malformed assembly %x accepted", bad)
		}
	}
}

// A hello Connection reassembles is credited to the sending Host exactly once,
// whichever decoder sees the packet first; single-segment hellos are still
// counted by Host itself.
func TestReassembledHelloIsCreditedToTheSendingHost(t *testing.T) {
	connectionConcurrencySetup(t)
	t.Cleanup(func() { conf.AggregateStore = nil; ResetHosts() })
	split, whole := clientHelloRecord(t, "split.example"), clientHelloRecord(t, "split.example")
	ja4 := wantClientHelloJA4(t, split)
	if wantClientHelloJA4(t, whole) != ja4 {
		t.Fatal("fixture hellos differ in JA4")
	}
	const client, server, other = "10.0.0.5", "198.51.100.7", "203.0.113.9"
	packets := helloSegmentPackets(t, []helloSegment{
		{src: client, dst: server, sport: 50002, dport: 443, seq: 1001, payload: split[:1448]},
		{src: client, dst: server, sport: 50002, dport: 443, seq: 1001, payload: split[:1448]},
		{src: server, dst: client, sport: 443, dport: 50002, seq: 9000},
		{src: client, dst: server, sport: 50002, dport: 443, seq: 2449, payload: split[1448:]},
		{src: client, dst: other, sport: 50003, dport: 443, seq: 1, payload: whole},
	})
	for _, order := range []string{"host first", "connection first"} {
		t.Run(order, func(t *testing.T) {
			storeModes(t, func(t *testing.T, store *aggregate.Store) {
				conf.AggregateStore = nil
				ResetConnections()
				ResetHosts()
				conf.AggregateStore = store
				defer func() { conf.AggregateStore = nil }()
				for _, p := range packets {
					if order == "host first" {
						hostDecoder.Handler(p)
						handlePacket(p)
					} else {
						handlePacket(p)
						hostDecoder.Handler(p)
					}
				}
				w := &hostTestWriter{}
				if err := hostDecoder.DeInit(&Decoder{Writer: w}); err != nil {
					t.Fatal(err)
				}
				byAddr := map[string]*types.Host{}
				for _, h := range w.records {
					byAddr[h.Addr] = h
				}
				sender := byAddr[client]
				if sender == nil || len(sender.Ja4Fingerprints) != 1 || sender.Ja4Fingerprints[0] != ja4 || sender.SNIs["split.example"] != 2 || len(sender.SNIs) != 1 {
					t.Fatalf("sender %v", sender)
				}
				for _, addr := range []string{server, other} {
					if h := byAddr[addr]; h == nil || len(h.Ja4Fingerprints) != 0 || len(h.SNIs) != 0 {
						t.Fatalf("receiver %s credited: %v", addr, h)
					}
				}
			})
		})
	}
	t.Run("host disabled", func(t *testing.T) {
		storeModes(t, func(t *testing.T, store *aggregate.Store) {
			conf.AggregateStore = nil
			ResetHosts()
			conf.AggregateStore = store
			defer func() { conf.AggregateStore = nil }()
			if records := runConnections(t, packets, store); len(records) != 2 {
				t.Fatalf("connections %d", len(records))
			}
			conf.AggregateStore = store
			if hosts.Size() != 0 {
				t.Fatal("a hello credit created a host")
			}
		})
	})
}

// A credit changes the host, so the next live flush rewrites it even though
// its packet count did not move.
func TestHelloCreditMarksTheHostForTheNextLiveFlush(t *testing.T) {
	connectionConcurrencySetup(t)
	t.Cleanup(func() { conf.AggregateStore = nil; ResetHosts() })
	packets := helloSegmentPackets(t, []helloSegment{{src: "10.0.0.5", dst: "198.51.100.7", sport: 50002, dport: 443, seq: 1}})
	storeModes(t, func(t *testing.T, store *aggregate.Store) {
		conf.AggregateStore = nil
		ResetHosts()
		conf.AggregateStore = store
		defer func() { conf.AggregateStore = nil }()
		hostDecoder.Handler(packets[0])
		w := &hostTestWriter{}
		d := &Decoder{Writer: w}
		if n := hostDecoder.FlushState(d); n != 2 {
			t.Fatalf("first flush %d", n)
		}
		(&hostHelloCredit{addr: "10.0.0.5", ja4: "t13d0000h2_000000000000_000000000000", sni: "late.example"}).apply()
		(&hostHelloCredit{addr: "192.0.2.99", ja4: "t13d0000h2_000000000000_000000000000"}).apply()
		if n := hostDecoder.FlushState(d); n != 1 {
			t.Fatalf("flush after credit wrote %d hosts, want 1", n)
		}
		last := w.records[len(w.records)-1]
		if last.Addr != "10.0.0.5" || last.SNIs["late.example"] != 1 || len(last.Ja4Fingerprints) != 1 {
			t.Fatalf("credited host %v", last)
		}
		if hosts.Size() != 2 {
			t.Fatal("a credit for an unknown address created a host")
		}
	})
}

// The in-memory final flush writes connections in key order, as the store
// does, whatever the number of stream workers.
func TestConnectionFinalFlushOrderIsDeterministic(t *testing.T) {
	connectionConcurrencySetup(t)
	conf.NumStreamWorkers = 8
	packets := connectionBenchmarkPackets(t, 64)
	tuple := func(c *types.Connection) string {
		a, b := net.JoinHostPort(c.SrcIP, c.SrcPort), net.JoinHostPort(c.DstIP, c.DstPort)
		if a > b {
			a, b = b, a
		}
		return a + "/" + b
	}
	var first []string
	for run := range 3 {
		records := runConnections(t, packets, nil)
		order := make([]string, len(records))
		for i, c := range records {
			order[i] = tuple(c)
		}
		if !sort.StringsAreSorted(order) || len(order) != 64 {
			t.Fatalf("run %d wrote %d records out of key order", run, len(order))
		}
		if first == nil {
			first = order
		} else if fmt.Sprint(order) != fmt.Sprint(first) {
			t.Fatalf("run %d order differs", run)
		}
	}
}
