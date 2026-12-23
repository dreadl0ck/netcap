package webui

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dreadl0ck/netcap/internal/exchange"
	"github.com/dreadl0ck/netcap/internal/netio"
	"github.com/dreadl0ck/netcap/types"
)

func TestHTTPContextProjection(t *testing.T) {
	want := &types.HTTP{ProducerID: "capture-http", RunID: "run", ExchangeID: "a", ParentObservationID: "p",
		NetworkScope: "s", CommitSequence: 11, CaptureSequence: 13, ExchangeRole: "observed", StatusCode: 204}
	full := *want
	full.Host, full.URL, full.UserAgent = "private", "/secret", "agent"
	full.TransportWriteNS = []int64{12, -23}
	raw, err := full.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	got, err := projectHTTPWire(nil, raw)
	expected, marshalErr := want.Marshal()
	if err != nil || marshalErr != nil || string(got) != string(expected) {
		t.Fatal("context wire differs from explicit allowlist", err, marshalErr)
	}
	for _, invalid := range [][]byte{raw[:len(raw)-1], {0x62, 0}, {0xe8, 3, 0}} {
		if _, err := projectHTTPWire(got[:0], invalid); err == nil {
			t.Fatal("malformed context accepted")
		}
	}
}

// Force publication order to differ from producer order on two independent SSE streams.
func TestExchangeFollowDelayedHTTP(t *testing.T) {
	useLiveCommits(t)
	dir := t.TempDir()
	open := func(kind string, typ types.Type) netio.AuditRecordWriter {
		w := netio.NewAuditRecordWriter(&netio.WriterConfig{Name: kind, Type: typ, Out: dir, Compress: true, Buffer: true, CompressionBlockSize: 1 << 20})
		if err := w.WriteHeader(typ); err != nil {
			t.Fatal(err)
		}
		return w
	}
	requests := open("HTTP", types.Type_NC_HTTP)
	connections := open("Connection", types.Type_NC_Connection)
	defer requests.Close(1)
	defer connections.Close(2)
	run := exchange.New("capture-http")
	id := strings.Repeat("a", 64)
	h := &types.HTTP{ExchangeID: run.Next(), ParentObservationID: id, NetworkScope: "if:1", StatusCode: 204, URL: "/private", Host: "private.test"}
	if err := run.Write(h, requests.Write); err != nil {
		t.Fatal(err)
	}
	emit := func(n uint64) {
		c := &types.Connection{ObservationID: id, NetworkScope: "if:1", SnapshotSequence: n}
		if err := run.WriteConnection(c, connections.Write); err != nil {
			t.Fatal(err)
		}
		if err := connections.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kind := "Connection"
		if r.URL.Path == "/HTTP" {
			kind = "HTTP"
		}
		HandleAuditFollow(w, r, filepath.Join(dir, kind+".ncap.gz"), kind)
	}))
	defer server.Close()
	client := &http.Client{Timeout: 10 * time.Second}
	follow := func(kind, encoding string) *bufio.Scanner {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/"+kind, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Netcap-Follow", encoding)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		return bufio.NewScanner(resp.Body)
	}
	server.Config.SetKeepAlivesEnabled(false)
	defer server.CloseClientConnections()
	httpStream, connStream := follow("HTTP", "connection-proto-v1"), follow("Connection", "connection-proto-v1")
	contextStream := follow("HTTP", "http-context-v1")
	next := func(scan *bufio.Scanner, event string) string {
		for scan.Scan() {
			if scan.Text() == "event: "+event && scan.Scan() {
				return strings.TrimPrefix(scan.Text(), "data: ")
			}
		}
		t.Fatalf("no %s: %v", event, scan.Err())
		return ""
	}
	receive := func() types.Connection {
		wire, err := base64.StdEncoding.DecodeString(next(connStream, "connection-proto-v1"))
		var c types.Connection
		if err != nil || c.Unmarshal(wire) != nil {
			t.Fatal("bad compact record")
		}
		return c
	}
	emit(1)
	first := receive()
	if err := requests.Flush(); err != nil {
		t.Fatal(err)
	}
	var child types.HTTP
	if err := json.Unmarshal([]byte(next(httpStream, "record")), &child); err != nil {
		t.Fatal(err)
	}
	wire, err := base64.StdEncoding.DecodeString(next(contextStream, "http-context-v1"))
	var projected types.HTTP
	if err != nil || projected.Unmarshal(wire) != nil || projected.URL != "" || projected.Host != "" ||
		child.URL != h.URL || child.Host != h.Host || projected.AvailableAtNS != 0 || projected.ExchangeID != h.ExchangeID ||
		projected.ParentObservationID != id || projected.CaptureSequence != 1 || projected.StatusCode != 204 {
		t.Fatal("HTTP projection lost context or included request data")
	}
	emit(2)
	second := receive()
	if child.CaptureSequence != 1 || first.CaptureSequence != 2 || second.CaptureSequence != 3 ||
		child.RunID == "" || first.RunID != child.RunID || second.RunID != child.RunID ||
		first.ObservationID != child.ParentObservationID || second.ObservationID != child.ParentObservationID {
		t.Fatal("cross-stream identity mismatch")
	}
}
