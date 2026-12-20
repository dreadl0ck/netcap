package packet

import (
	"testing"

	"github.com/dreadl0ck/tlsx"

	"github.com/dreadl0ck/netcap/internal/aggregate"
)

func TestStreamingTLSHandshakeWithoutJA4Plus(t *testing.T) {
	connectionConcurrencySetup(t)
	hello := clientHelloRecord(t, "stream.example")
	server := serverHelloRecord()
	var parsed tlsx.ClientHello
	if err := parsed.Unmarshal(hello); err != nil {
		t.Fatal(err)
	}
	syn := obsC2S(100, 0, nil)
	syn.syn = true
	synack := obsS2C(900, 101, nil)
	synack.syn, synack.ack = true, true
	packets := helloSegmentPackets(t, []helloSegment{
		syn, synack, obsC2S(101, 901, nil),
		obsC2S(101, 901, hello),
		obsS2C(901, 101+uint32(len(hello)), server),
	})
	storeModes(t, func(t *testing.T, store *aggregate.Store) {
		c := onlyRecord(t, runConnections(t, packets, store))
		if c.TlsHandshakeNanos != ms(1) || c.Timing.ClientHelloToServerHelloNS != ms(1) {
			t.Fatalf("handshake nanos %d timing %d", c.TlsHandshakeNanos, c.Timing.ClientHelloToServerHelloNS)
		}
		tls := c.StreamingTLS
		if tls == nil || !tls.ClientHelloPresent || !tls.ServerHelloPresent || !tls.SNIPresent || !tls.ALPNPresent {
			t.Fatalf("tls summaries %+v", tls)
		}
		if tls.CipherSuiteCount != uint32(len(parsed.CipherSuites)) || tls.ExtensionCount != uint32(len(parsed.AllExtensions)) {
			t.Fatalf("counts cipher=%d ext=%d want %d/%d", tls.CipherSuiteCount, tls.ExtensionCount, len(parsed.CipherSuites), len(parsed.AllExtensions))
		}
		if tls.Version == 0 || !tls.JA4Present || !tls.JA4SPresent || tls.HandshakeNanos != ms(1) || c.Ja4 == "" || c.Sni != "stream.example" {
			t.Fatalf("tls identity %+v ja4=%q sni=%q", tls, c.Ja4, c.Sni)
		}
	})
}

func TestStreamingHTTPCountersAreCausal(t *testing.T) {
	connectionConcurrencySetup(t)
	req1 := []byte("GET /one HTTP/1.1\r\nHost: c2.example\r\nUser-Agent: beacon/1.0\r\n\r\n")
	res1 := []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	req2 := []byte("POST /two HTTP/1.1\r\nHost: c2.example\r\nUser-Agent: beacon/1.0\r\nContent-Length: 3\r\n\r\nabc")
	res2head := []byte("HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\n")
	res2body := []byte("miss")
	syn := helloSegment{src: obsClient, dst: obsServer, sport: 50000, dport: 80, seq: 100, syn: true}
	synack := helloSegment{src: obsServer, dst: obsClient, sport: 80, dport: 50000, seq: 900, ackn: 101, syn: true, ack: true}
	ack := helloSegment{src: obsClient, dst: obsServer, sport: 50000, dport: 80, seq: 101, ackn: 901, ack: true}
	cseq, sseq := uint32(101), uint32(901)

	afterRequest := onlyRecord(t, runConnections(t, helloSegmentPackets(t, []helloSegment{
		syn, synack, ack,
		{src: obsClient, dst: obsServer, sport: 50000, dport: 80, seq: cseq, ackn: sseq, payload: req1},
	}), nil))
	if afterRequest.StreamingHTTP == nil || afterRequest.StreamingHTTP.RequestCount != 1 || afterRequest.StreamingHTTP.ResponseCount != 0 {
		t.Fatalf("request snapshot %+v", afterRequest.StreamingHTTP)
	}
	if !afterRequest.StreamingHTTP.HostPresent || afterRequest.StreamingHTTP.HostLenMax != uint32(len("c2.example")) || !afterRequest.StreamingHTTP.UserAgentPresent {
		t.Fatalf("header stats %+v", afterRequest.StreamingHTTP)
	}

	cseq += uint32(len(req1))
	beforeBody := onlyRecord(t, runConnections(t, helloSegmentPackets(t, []helloSegment{
		syn, synack, ack,
		{src: obsClient, dst: obsServer, sport: 50000, dport: 80, seq: 101, ackn: sseq, payload: req1},
		{src: obsServer, dst: obsClient, sport: 80, dport: 50000, seq: sseq, ackn: cseq, payload: res1},
		{src: obsClient, dst: obsServer, sport: 50000, dport: 80, seq: cseq, ackn: sseq + uint32(len(res1)), payload: req2},
		{src: obsServer, dst: obsClient, sport: 80, dport: 50000, seq: sseq + uint32(len(res1)), ackn: cseq + uint32(len(req2)), payload: res2head},
	}), nil))
	http := beforeBody.StreamingHTTP
	if http == nil || http.RequestCount != 2 || http.ResponseCount != 2 || http.Status2XX != 1 || http.Status4XX != 1 || !http.POSTOrWrite || http.WriteMethodCount != 1 {
		t.Fatalf("pre-body counters %+v", http)
	}

	packets := helloSegmentPackets(t, []helloSegment{
		syn, synack, ack,
		{src: obsClient, dst: obsServer, sport: 50000, dport: 80, seq: 101, ackn: sseq, payload: req1},
		{src: obsServer, dst: obsClient, sport: 80, dport: 50000, seq: sseq, ackn: cseq, payload: res1},
		{src: obsClient, dst: obsServer, sport: 50000, dport: 80, seq: cseq, ackn: sseq + uint32(len(res1)), payload: req2},
		{src: obsServer, dst: obsClient, sport: 80, dport: 50000, seq: sseq + uint32(len(res1)), ackn: cseq + uint32(len(req2)), payload: res2head},
		{src: obsServer, dst: obsClient, sport: 80, dport: 50000, seq: sseq + uint32(len(res1)+len(res2head)), ackn: cseq + uint32(len(req2)), payload: res2body},
	})
	storeModes(t, func(t *testing.T, store *aggregate.Store) {
		final := onlyRecord(t, runConnections(t, packets, store))
		got := final.StreamingHTTP
		if got == nil || got.RequestCount != 2 || got.ResponseCount != 2 || got.Status2XX != 1 || got.Status4XX != 1 || got.Status5XX != 0 {
			t.Fatalf("final counters %+v", got)
		}
		if got.UserAgentLenMax != uint32(len("beacon/1.0")) || got.HostLenSum != uint64(2*len("c2.example")) {
			t.Fatalf("length stats %+v", got)
		}
	})
}

func TestStreamingHTTPStorageRoundTrip(t *testing.T) {
	connectionConcurrencySetup(t)
	p := connectionBenchmarkPackets(t, 1)[0]
	c := makeConnection(p, connectionID{Tuple: "http", IPProtocol: 6}, p.LinkLayer(), p.NetworkLayer(), p.TransportLayer(), 0)
	c.http = &httpAssembly{client: httpSide{buf: []byte("GET /"), next: 12, seen: true, mode: httpModeHeaders}}
	wire, err := marshalConnection(c)
	if err != nil {
		t.Fatal(err)
	}
	other, err := unmarshalConnection(wire)
	if err != nil {
		t.Fatal(err)
	}
	if other.http == nil || string(other.http.client.buf) != "GET /" || other.http.client.next != 12 || !other.http.client.seen {
		t.Fatalf("http assembly %+v", other.http)
	}
}
