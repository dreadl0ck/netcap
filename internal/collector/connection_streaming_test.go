package collector

import (
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"
)

func TestStreamingHTTPSnapshotsMatchCaptureFinal(t *testing.T) {
	wire, input := newBookCapture(t)
	clientSeq, serverSeq := uint32(1000), uint32(5000)
	send := func(at time.Duration, src, dst string, sport, dport layers.TCPPort, seq, ack uint32, flags string, payload string) {
		wire.offset = at - time.Duration(wire.n)*100*time.Microsecond
		tcp := &layers.TCP{SrcPort: sport, DstPort: dport, Seq: seq, Ack: ack, ACK: true, PSH: payload != "", Window: 65535}
		switch flags {
		case "syn":
			tcp.SYN, tcp.ACK = true, false
		case "synack":
			tcp.SYN, tcp.ACK = true, true
		}
		wire.packet(src, dst, tcp, payload, false)
	}
	req1 := "GET /one HTTP/1.1\r\nHost: c2.example\r\nUser-Agent: beacon/1.0\r\n\r\n"
	res1 := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	req2 := "POST /two HTTP/1.1\r\nHost: c2.example\r\nUser-Agent: beacon/1.0\r\nContent-Length: 3\r\n\r\nabc"
	res2 := "HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\nmiss"
	req3 := "GET /three HTTP/1.1\r\nHost: c2.example\r\nUser-Agent: beacon/1.0\r\n\r\n"
	res3 := "HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n"

	send(0, "192.0.2.1", "192.0.2.2", 40000, 80, clientSeq, 0, "syn", "")
	send(10*time.Millisecond, "192.0.2.2", "192.0.2.1", 80, 40000, serverSeq, clientSeq+1, "synack", "")
	send(20*time.Millisecond, "192.0.2.1", "192.0.2.2", 40000, 80, clientSeq+1, serverSeq+1, "ack", "")
	clientSeq++
	serverSeq++
	send(100*time.Millisecond, "192.0.2.1", "192.0.2.2", 40000, 80, clientSeq, serverSeq, "ack", req1)
	clientSeq += uint32(len(req1))
	send(200*time.Millisecond, "192.0.2.2", "192.0.2.1", 80, 40000, serverSeq, clientSeq, "ack", res1)
	serverSeq += uint32(len(res1))
	send(2100*time.Millisecond, "192.0.2.1", "192.0.2.2", 40000, 80, clientSeq, serverSeq, "ack", req2)
	clientSeq += uint32(len(req2))
	send(2200*time.Millisecond, "192.0.2.2", "192.0.2.1", 80, 40000, serverSeq, clientSeq, "ack", res2)
	serverSeq += uint32(len(res2))
	send(4100*time.Millisecond, "192.0.2.1", "192.0.2.2", 40000, 80, clientSeq, serverSeq, "ack", req3)
	clientSeq += uint32(len(req3))
	send(4200*time.Millisecond, "192.0.2.2", "192.0.2.1", 80, 40000, serverSeq, clientSeq, "ack", res3)

	cfg := ultimateCaptureConfig(t.TempDir(), 1, 0)
	cfg.DecoderConfig.IncludeDecoders = "Connection"
	cfg.ReassembleConnections = false
	cfg.ConnectionSnapshotInterval = 2 * time.Second
	rows := collectConnections(t, cfg, input)
	if len(rows) < 4 {
		t.Fatalf("got %d snapshots", len(rows))
	}
	var prevOrdinal uint64
	var prevAt int64
	want := []struct {
		req, res, s2, s4, s5 uint64
		write                bool
	}{
		{0, 0, 0, 0, 0, false},
		{1, 1, 1, 0, 0, false},
		{2, 2, 1, 1, 0, true},
		{3, 3, 1, 1, 1, true},
	}
	if len(rows) != len(want) {
		for i, row := range rows {
			t.Logf("row %d reason=%s packets=%d http=%+v checkpoint=%+v", i, row.Checkpoint.GetReason(), row.NumPackets64, row.StreamingHTTP, row.Checkpoint)
		}
		t.Fatalf("got %d snapshots, want %d", len(rows), len(want))
	}
	for i, row := range rows {
		if row.Checkpoint == nil || row.Checkpoint.InputPacketOrdinal < prevOrdinal || row.Checkpoint.SnapshotAtNS < prevAt {
			t.Fatalf("snapshot ordinal/clock regressed at %d: %+v", i, row.Checkpoint)
		}
		prevOrdinal, prevAt = row.Checkpoint.InputPacketOrdinal, row.Checkpoint.SnapshotAtNS
		http := row.StreamingHTTP
		if want[i].req == 0 {
			if http != nil && (http.RequestCount != 0 || http.ResponseCount != 0) {
				t.Fatalf("initial snapshot leaked HTTP %+v", http)
			}
			continue
		}
		if http == nil || http.RequestCount != want[i].req || http.ResponseCount != want[i].res || http.Status2XX != want[i].s2 || http.Status4XX != want[i].s4 || http.Status5XX != want[i].s5 || http.POSTOrWrite != want[i].write {
			t.Fatalf("snapshot %d HTTP %+v want %+v", i, http, want[i])
		}
		if i < len(rows)-1 && http.ResponseCount >= want[len(want)-1].res && want[i].res < want[len(want)-1].res {
			t.Fatalf("snapshot %d observed a later response", i)
		}
	}
	final := rows[len(rows)-1]
	if final.Checkpoint == nil || !final.Checkpoint.Final || final.StreamingHTTP.RequestCount != 3 || final.StreamingHTTP.ResponseCount != 3 {
		t.Fatalf("final row %+v", final.StreamingHTTP)
	}
}

func TestStreamingTLSSnapshotsWithoutJA4Plus(t *testing.T) {
	wire, input := newBookCapture(t)
	hello := testClientHello(t)
	server := testServerHello()
	clientSeq, serverSeq := uint32(1000), uint32(5000)
	send := func(at time.Duration, src, dst string, sport, dport layers.TCPPort, seq, ack uint32, syn bool, payload []byte) {
		wire.offset = at - time.Duration(wire.n)*100*time.Microsecond
		tcp := &layers.TCP{SrcPort: sport, DstPort: dport, Seq: seq, Ack: ack, SYN: syn, ACK: !syn || ack != 0, PSH: len(payload) > 0, Window: 65535}
		if syn && ack == 0 {
			tcp.ACK = false
		}
		wire.packet(src, dst, tcp, string(payload), false)
	}
	send(0, "192.0.2.1", "192.0.2.2", 40000, 443, clientSeq, 0, true, nil)
	send(10*time.Millisecond, "192.0.2.2", "192.0.2.1", 443, 40000, serverSeq, clientSeq+1, true, nil)
	send(20*time.Millisecond, "192.0.2.1", "192.0.2.2", 40000, 443, clientSeq+1, serverSeq+1, false, nil)
	send(30*time.Millisecond, "192.0.2.1", "192.0.2.2", 40000, 443, clientSeq+1, serverSeq+1, false, hello)
	send(40*time.Millisecond, "192.0.2.2", "192.0.2.1", 443, 40000, serverSeq+1, clientSeq+1+uint32(len(hello)), false, server)

	cfg := ultimateCaptureConfig(t.TempDir(), 1, 0)
	cfg.DecoderConfig.IncludeDecoders = "Connection"
	cfg.ReassembleConnections = false
	cfg.ConnectionSnapshotInterval = 2 * time.Second
	rows := collectConnections(t, cfg, input)
	if len(rows) == 0 {
		t.Fatal("no connection snapshots")
	}
	final := rows[len(rows)-1]
	if final.TlsHandshakeNanos <= 0 || final.StreamingTLS == nil || !final.StreamingTLS.ClientHelloPresent || !final.StreamingTLS.ServerHelloPresent {
		t.Fatalf("final TLS %+v handshake=%d", final.StreamingTLS, final.TlsHandshakeNanos)
	}
	if !final.StreamingTLS.SNIPresent || !final.StreamingTLS.JA4Present || !final.StreamingTLS.JA4SPresent || final.StreamingTLS.CipherSuiteCount == 0 {
		t.Fatalf("numeric TLS summaries %+v", final.StreamingTLS)
	}
	for i, row := range rows {
		if row.Checkpoint != nil && i > 0 && row.Checkpoint.InputPacketOrdinal < rows[i-1].Checkpoint.InputPacketOrdinal {
			t.Fatalf("ordinal regressed at %d", i)
		}
		if row.StreamingTLS != nil && row.StreamingTLS.ServerHelloPresent && row.NumPackets64 < 5 {
			t.Fatalf("snapshot %d saw ServerHello before it was admitted: packets=%d", i, row.NumPackets64)
		}
	}
}

func testClientHello(t *testing.T) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer server.Close()
	go func() {
		defer client.Close()
		_ = tls.Client(client, &tls.Config{ServerName: "stream.example", InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}}).Handshake()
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

func testServerHello() []byte {
	alpn := []byte{0x00, 0x10, 0x00, 0x0b, 0x00, 0x09, 0x08, 'h', 't', 't', 'p', '/', '1', '.', '1'}
	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00, 0xc0, 0x2f, 0x00, byte(len(alpn)>>8), byte(len(alpn)))
	body = append(body, alpn...)
	handshake := append([]byte{0x02, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{0x16, 0x03, 0x03, byte(len(handshake) >> 8), byte(len(handshake))}, handshake...)
}
