package tls

import (
	"github.com/dreadl0ck/netcap/internal/netio"
	"github.com/dreadl0ck/netcap/types"
	"github.com/gogo/protobuf/proto"
	"testing"
)

type helloWriter struct {
	netio.AuditRecordWriter
	messages []proto.Message
}

func (w *helloWriter) Write(m proto.Message) error {
	w.messages = append(w.messages, proto.Clone(m))
	return nil
}

func TestClientHelloEveryTCPAndRecordBoundary(t *testing.T) {
	h, _ := recordTestSetup(t)
	old, count := ClientHelloDecoder.Writer, ClientHelloDecoder.NumRecordsWritten
	t.Cleanup(func() { ClientHelloDecoder.Writer, ClientHelloDecoder.NumRecordsWritten = old, count })
	// TLS 1.2 ClientHello: random, empty session id, one cipher, null compression.
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0xc0, 0x2f, 1, 0, 0, 0)
	message := append([]byte{1, 0, 0, byte(len(body))}, body...)
	for recordSplit := 1; recordSplit < len(message); recordSplit++ {
		wire := append(recordWire(22, message[:recordSplit]), recordWire(22, message[recordSplit:])...)
		for split := 1; split < len(wire); split++ {
			w := &helloWriter{}
			ClientHelloDecoder.Writer = w
			f := &tlsRecordFramer{reader: h, emit: func(_ *types.TLSRecord) {}}
			f.feed(wire[:split], 123)
			f.feed(wire[split:], 456)
			f.eof()
			if len(w.messages) != 1 {
				t.Fatalf("record %d TCP %d: %d hellos", recordSplit, split, len(w.messages))
			}
			r := w.messages[0].(*types.TLSClientHello)
			if r.Timestamp != 123 || r.SrcIP != "192.0.2.1" || r.Ja4 == "" || r.CommunityID != "community" {
				t.Fatal(r)
			}
		}
	}
	for cut := 1; cut < len(message); cut++ {
		w := &helloWriter{}
		ClientHelloDecoder.Writer = w
		f := &tlsRecordFramer{reader: h, emit: func(_ *types.TLSRecord) {}}
		f.feed(recordWire(22, message[:cut]), 1)
		f.gap(1, 2)
		f.feed(recordWire(22, message[cut:]), 3)
		f.eof()
		if len(w.messages) != 0 {
			t.Fatal("hello synthesized across capture gap")
		}
	}
}

// The deframer hands tlsx a record header it made up (version 3.3), so a hello
// must be fingerprinted from its own client_version and ALPN: a TLS 1.0 hello
// offering http/1.1 is t10...h1 whatever record it travelled in.
func TestClientHelloJA4FollowsTheHelloNotTheRecord(t *testing.T) {
	h, _ := recordTestSetup(t)
	old, count := ClientHelloDecoder.Writer, ClientHelloDecoder.NumRecordsWritten
	t.Cleanup(func() { ClientHelloDecoder.Writer, ClientHelloDecoder.NumRecordsWritten = old, count })

	sni := []byte{0, 0, 0, 16, 0, 14, 0, 0, 11}
	sni = append(sni, "example.com"...)
	alpn := []byte{0, 16, 0, 11, 0, 9, 8}
	alpn = append(alpn, "http/1.1"...)
	extensions := append(sni, alpn...)

	// client_version 1.0, random, empty session id, two ciphers, null compression.
	body := append([]byte{3, 1}, make([]byte, 32)...)
	body = append(body, 0, 0, 4, 0xc0, 0x2f, 0xc0, 0x30, 1, 0, byte(len(extensions)>>8), byte(len(extensions)))
	body = append(body, extensions...)
	message := append([]byte{1, 0, 0, byte(len(body))}, body...)

	w := &helloWriter{}
	ClientHelloDecoder.Writer = w
	f := &tlsRecordFramer{reader: h, emit: func(_ *types.TLSRecord) {}}
	f.feed(recordWire(22, message), 1)
	f.eof()

	if len(w.messages) != 1 {
		t.Fatalf("%d hellos, want 1", len(w.messages))
	}
	hello := w.messages[0].(*types.TLSClientHello)
	if hello.HandshakeVersion != 0x0301 {
		t.Fatalf("HandshakeVersion = 0x%04x, want 0x0301", hello.HandshakeVersion)
	}
	if want := "t10d0202h1_04659ec43a24_000000000000"; hello.Ja4 != want {
		t.Errorf("Ja4 = %s, want %s", hello.Ja4, want)
	}
}
