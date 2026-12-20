package proxy

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dreadl0ck/netcap/internal/exchange"
	"github.com/dreadl0ck/netcap/internal/netio"
	"github.com/dreadl0ck/netcap/types"
	"github.com/gogo/protobuf/proto"
	"go.uber.org/zap"
)

func TestTransportWriteHistory(t *testing.T) {
	trace := &writeTrace{start: time.Now()}
	trace.record(httptrace.WroteRequestInfo{Err: io.ErrClosedPipe})
	trace.record(httptrace.WroteRequestInfo{})
	var first, last types.HTTP
	trace.snapshot(&first)
	for range 70 {
		trace.record(httptrace.WroteRequestInfo{})
	}
	trace.snapshot(&last)
	if len(first.TransportWriteNS) != 2 || first.TransportWriteNS[0] >= 0 || first.TransportWriteNS[1] <= 0 ||
		first.TransportWrites != 1 || last.TransportWrites != 71 || len(last.TransportWriteNS) != 64 || last.TransportWriteOverflow != 8 {
		t.Fatal("transport history lost callback outcomes or overflow")
	}
}

type exchangeLog struct {
	netio.AuditRecordWriter
	rows []*types.HTTP
}

func (l *exchangeLog) Write(m proto.Message) error {
	l.rows = append(l.rows, proto.Clone(m).(*types.HTTP))
	return nil
}

type labTransport struct{}

func TestIdenticalPathsReverseCompletion(t *testing.T) {
	old := proxyLog
	proxyLog = zap.NewNop()
	defer func() { proxyLog = old }()
	const n = 16
	arrived := make(chan int, n)
	release := make([]chan struct{}, n)
	for i := range release {
		release[i] = make(chan struct{})
	}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i, err := strconv.Atoi(r.URL.Query().Get("fixture"))
		if err != nil || i < 0 || i >= n || r.URL.Path != "/same" || r.Header.Get("X-Request-ID") != "same" {
			t.Error("invalid fixture request")
			return
		}
		arrived <- i
		select {
		case <-release[i]:
			w.WriteHeader(210 + i)
		case <-r.Context().Done():
		}
	}))
	defer backend.Close()
	defer backend.CloseClientConnections()
	u, _ := url.Parse(backend.URL)
	log := &exchangeLog{}
	p := &reverseProxy{rp: httputil.NewSingleHostReverseProxy(u), writer: log, run: exchange.New("net-proxy")}
	p.rp.Transport = &netcapTransport{proxy: p, rt: backend.Client().Transport, targetURL: u}
	completed := make(chan int, n)
	deadline := time.After(10 * time.Second)
	for i := range n {
		go func() {
			req := httptest.NewRequest("GET", "/same?fixture="+strconv.Itoa(i), nil)
			req.Header.Set("X-Request-ID", "same")
			w := httptest.NewRecorder()
			p.ServeHTTP(w, req)
			completed <- w.Code
		}()
		select {
		case got := <-arrived:
			if got != i {
				t.Fatal("unexpected backend arrival", got)
			}
		case <-deadline:
			t.Fatal("backend admission stalled")
		}
	}
	for i := n - 1; i >= 0; i-- {
		close(release[i])
		select {
		case status := <-completed:
			if status != 210+i {
				t.Fatal("unexpected client status", status)
			}
		case <-deadline:
			t.Fatal("backend response stalled")
		}
	}
	if len(log.rows) != 2*n {
		t.Fatal("incomplete ledger", len(log.rows))
	}
	for i := range n {
		front, back := log.rows[i], log.rows[2*n-1-i]
		if front.URL != "/same" || back.URL != front.URL || front.ExchangeRole != "inbound" || back.ExchangeRole != "upstream" ||
			front.ExchangeID == "" || back.ForwardedFrom != front.ExchangeID || back.StatusCode != int32(210+i) || back.LinkStatus != "verified" {
			t.Fatal("wrong parent under reverse completion", i)
		}
	}
}

func (labTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path == "/fail" {
		return nil, errors.New("test backend unavailable")
	}
	r := &http.Response{StatusCode: 204, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(""))}
	if req.URL.Path == "/start" {
		r.StatusCode = 302
		r.Header.Set("Location", "/end")
	}
	return r, nil
}

func TestProxyExchangeLedger(t *testing.T) {
	old := proxyLog
	proxyLog = zap.NewNop()
	defer func() { proxyLog = old }()
	u, _ := url.Parse("http://fixture.invalid")
	log := &exchangeLog{}
	p := &reverseProxy{rp: httputil.NewSingleHostReverseProxy(u), writer: log, run: exchange.New("net-proxy")}
	p.rp.Transport = &netcapTransport{proxy: p, rt: labTransport{}, targetURL: u}
	p.rp.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) { w.WriteHeader(502) }
	var wg sync.WaitGroup
	for i := range 64 {
		wg.Go(func() {
			path, want := "/start", 204
			if i%2 == 0 {
				path, want = "/fail", 502
			}
			req := httptest.NewRequest("GET", path, nil)
			req.Header.Set("X-Request-ID", "duplicate")
			w := httptest.NewRecorder()
			p.ServeHTTP(w, req)
			if w.Code != want {
				t.Errorf("unexpected status %d", w.Code)
			}
		})
	}
	wg.Wait()
	seen := make(map[string]bool)
	paths := make(map[string]string)
	counts := make(map[string]uint32)
	for i, r := range log.rows {
		if r.ExchangeID == "" || r.RunID != log.rows[0].RunID || r.CommitSequence != uint64(i+1) || seen[r.ExchangeID] {
			t.Fatalf("bad identity: %+v", r)
		}
		seen[r.ExchangeID] = true
		if r.ExchangeRole == "inbound" {
			paths[r.ExchangeID] = r.URL
			continue
		}
		parent := r.ForwardedFrom
		counts[parent]++
		if r.LinkStatus != "verified" || paths[parent] == "" || counts[parent] != r.AttemptIndex ||
			(paths[parent] == "/fail") != (r.AttemptOutcome == "transport-error") {
			t.Fatalf("invalid forwarding relationship: %+v", r)
		}
	}
	if len(paths) != 64 || len(counts) != 64 || len(log.rows) != 160 {
		t.Fatalf("missing records: %d / %d / %d", len(paths), len(counts), len(log.rows))
	}
}
