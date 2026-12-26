package webui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dreadl0ck/netcap/types"
	"github.com/gogo/protobuf/proto"
)

type multiFixture struct {
	s          *Server
	h          http.Handler
	a, b       string // output directories
	idA, idB   string // FileInfo ids
	inA, inB   string // input files
	outA, outB string
}

// newMultiFixture builds a local-mode server with two analysed captures whose
// records interleave in time.
func newMultiFixture(t *testing.T) *multiFixture {
	t.Helper()
	root := t.TempDir()
	f := &multiFixture{a: filepath.Join(root, "out-a"), b: filepath.Join(root, "out-b"), inA: filepath.Join(root, "alpha.pcap"), inB: filepath.Join(root, "beta.pcap")}
	for _, dir := range []string{f.a, f.b} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for path, content := range map[string]string{f.inA: "capture alpha", f.inB: "capture beta"} {
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	f.idA, f.idB = calculateFileHash(f.inA), calculateFileHash(f.inB)

	writeTimelineAuditFile(t, f.a, "Host", types.Type_NC_Host, []proto.Message{
		&types.Host{Addr: "10.0.0.1", NumPackets: 5, Bytes: 100, TimestampFirst: 10, TimestampLast: 20, DNSNames: []string{"a.example"}},
		&types.Host{Addr: "10.0.0.2", NumPackets: 1, Bytes: 10, TimestampFirst: 11, TimestampLast: 12},
	})
	writeTimelineAuditFile(t, f.b, "Host", types.Type_NC_Host, []proto.Message{
		&types.Host{Addr: "10.0.0.1", NumPackets: 7, Bytes: 50, TimestampFirst: 5, TimestampLast: 15, DNSNames: []string{"b.example"}},
		&types.Host{Addr: "10.0.0.3", NumPackets: 2, Bytes: 20, TimestampFirst: 6, TimestampLast: 7},
	})
	writeTimelineAuditFile(t, f.a, "DNS", types.Type_NC_DNS, []proto.Message{dnsRecord(1, "10.0.0.1", "a"), dnsRecord(3, "10.0.0.1", "a"), dnsRecord(5, "10.0.0.1", "a")})
	writeTimelineAuditFile(t, f.b, "DNS", types.Type_NC_DNS, []proto.Message{dnsRecord(2, "10.0.0.1", "b"), dnsRecord(4, "10.0.0.1", "b"), dnsRecord(6, "10.0.0.1", "b")})
	writeTimelineAuditFile(t, f.a, "Alert", types.Type_NC_Alert, []proto.Message{
		&types.Alert{Timestamp: 10_000_000, Name: "scan", RuleName: "scan", Severity: "high", SrcIP: "10.0.0.1", DstIP: "10.0.0.9"},
		&types.Alert{Timestamp: 30_000_000, Name: "scan", RuleName: "scan", Severity: "high", SrcIP: "10.0.0.1", DstIP: "10.0.0.9"},
	})
	writeTimelineAuditFile(t, f.b, "Alert", types.Type_NC_Alert, []proto.Message{
		&types.Alert{Timestamp: 20_000_000, Name: "scan", RuleName: "scan", Severity: "high", SrcIP: "10.0.0.1", DstIP: "10.0.0.9"},
		&types.Alert{Timestamp: 40_000_000, Name: "scan", RuleName: "scan", Severity: "high", SrcIP: "10.0.0.1", DstIP: "10.0.0.9"},
	})
	writeTimelineAuditFile(t, f.a, "Connection", types.Type_NC_Connection, []proto.Message{
		&types.Connection{TimestampFirst: 100, SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: "1", DstPort: "80", TransportProto: "TCP"},
		&types.Connection{TimestampFirst: 300, SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: "3", DstPort: "80", TransportProto: "TCP"},
	})
	writeTimelineAuditFile(t, f.b, "Connection", types.Type_NC_Connection, []proto.Message{
		&types.Connection{TimestampFirst: 200, SrcIP: "10.0.0.1", DstIP: "10.0.0.3", SrcPort: "2", DstPort: "443", TransportProto: "TCP"},
		&types.Connection{TimestampFirst: 400, SrcIP: "10.0.0.1", DstIP: "10.0.0.3", SrcPort: "4", DstPort: "443", TransportProto: "TCP"},
	})
	if err := os.WriteFile(filepath.Join(f.b, "net.log"), []byte("beta log"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.s = &Server{
		outDir: f.a, activeInputFile: f.inA, inputFiles: []string{f.inA, f.inB},
		fileOutputDirs: map[string]string{f.inA: f.a, f.inB: f.b},
		completedFiles: map[string]bool{f.inA: true, f.inB: true},
		fileIDToPath:   map[string]string{},
	}
	f.h = multiTestRouter(f.s)
	return f
}

func multiTestRouter(s *Server) http.Handler {
	mux := http.NewServeMux()
	for pattern, h := range map[string]http.HandlerFunc{
		"/api/hosts":             s.handleHosts,
		"/api/hosts/top-talkers": s.handleHostsTopTalkers,
		"/api/audit/":            s.handleAuditRecords,
		"/api/audit-stats":       s.handleAuditStats,
		"/api/alerts":            s.handleAlerts,
		"/api/alerts/grouped":    s.handleGroupedAlerts,
		"/api/connections":       s.handleConnections,
		"/api/logs/":             s.handleLogContent,
		"/api/timeline/meta":     s.handleTimelineMeta,
	} {
		s.handleAPI(mux, pattern, h)
	}
	return s.captureSelectionMiddleware(mux)
}

func get(t *testing.T, h http.Handler, target string, prepare ...func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, target, nil)
	for _, p := range prepare {
		p(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func decodeBody(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode %d %q: %v", w.Code, w.Body.String(), err)
	}
	return out
}

func captureIDs(row map[string]any) []string {
	var ids []string
	for _, ref := range row["captures"].([]any) {
		ids = append(ids, ref.(map[string]any)["id"].(string))
	}
	return ids
}

func TestMultiCaptureHostsMergeByAddress(t *testing.T) {
	f := newMultiFixture(t)
	for _, query := range []string{"scope=all", "scope=" + f.idA + "&scope=" + f.idB} {
		w := get(t, f.h, "/api/hosts?"+query)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", query, w.Code, w.Body.String())
		}
		body := decodeBody(t, w)
		hosts := body["hosts"].([]any)
		if len(hosts) != 3 || body["totalCount"].(float64) != 3 {
			t.Fatalf("%s: want 3 merged hosts, got %v", query, body)
		}
		merged := hosts[0].(map[string]any)
		if merged["addr"] != "10.0.0.1" || merged["numPackets"].(float64) != 12 || merged["bytes"].(float64) != 150 ||
			merged["timestampFirst"].(float64) != 5 || merged["timestampLast"].(float64) != 20 {
			t.Fatalf("merged host counters wrong: %v", merged)
		}
		if names := merged["dnsNames"].([]any); len(names) != 2 {
			t.Fatalf("dnsNames not unioned: %v", names)
		}
		if ids := captureIDs(merged); !slices.Equal(ids, []string{f.idA, f.idB}) {
			t.Fatalf("captures = %v", ids)
		}
		if ref := merged["captures"].([]any)[0].(map[string]any); ref["name"] != "alpha.pcap" {
			t.Fatalf("capture name = %v", ref)
		}
		for _, row := range hosts[1:] {
			if len(captureIDs(row.(map[string]any))) != 1 {
				t.Fatalf("single-capture host lists several captures: %v", row)
			}
		}
		if body["identity"].(map[string]any)["state"] != "multi_capture" || len(body["identities"].([]any)) != 2 {
			t.Fatalf("identity: %v %v", body["identity"], body["identities"])
		}
	}
	// One id is an explicit single selection and needs no attribution.
	body := decodeBody(t, get(t, f.h, "/api/hosts?scope="+f.idB))
	if len(body["hosts"].([]any)) != 2 || strings.Contains(fmtJSON(body), "captures") {
		t.Fatalf("single scope: %v", body)
	}
}

func fmtJSON(v any) string {
	data, _ := json.Marshal(v)
	return string(data)
}

func auditStreamRecords(t *testing.T, w *httptest.ResponseRecorder) ([]map[string]any, map[string]any) {
	t.Helper()
	if w.Code != 200 {
		t.Fatalf("stream: %d %s", w.Code, w.Body.String())
	}
	var records []map[string]any
	var complete map[string]any
	for _, event := range parseSSE(w.Body.Bytes()) {
		var data map[string]any
		if err := json.Unmarshal(event.data, &data); err != nil {
			t.Fatalf("event %s: %v", event.name, err)
		}
		switch event.name {
		case "record":
			records = append(records, data)
		case "complete":
			complete = data
		case "error":
			t.Fatalf("stream error: %v", data)
		}
	}
	return records, complete
}

func TestMultiCaptureAuditRecordsMergeInTimeOrder(t *testing.T) {
	f := newMultiFixture(t)
	records, complete := auditStreamRecords(t, get(t, f.h, "/api/audit/DNS/stream?scope=all&offset=1&limit=3"))
	var times []float64
	for _, record := range records {
		times = append(times, record["Timestamp"].(float64))
	}
	if !slices.Equal(times, []float64{2, 3, 4}) {
		t.Fatalf("page times = %v", times)
	}
	if ids := captureIDs(records[0]); !slices.Equal(ids, []string{f.idB}) {
		t.Fatalf("record captures = %v", ids)
	}
	if complete["total"].(float64) != 6 || complete["count"].(float64) != 3 || complete["nextOffset"].(float64) != 4 || complete["hasMore"] != true {
		t.Fatalf("completion = %v", complete)
	}
	// The last page ends the merged stream.
	records, complete = auditStreamRecords(t, get(t, f.h, "/api/audit/DNS/stream?scope=all&offset=4&limit=3"))
	if len(records) != 2 || complete["hasMore"] != false {
		t.Fatalf("last page: %d records, %v", len(records), complete)
	}
	// Pages of one record each walk the whole merged order.
	times = nil
	for offset := 0; offset < 6; offset++ {
		page, _ := auditStreamRecords(t, get(t, f.h, "/api/audit/DNS/stream?scope=all&limit=1&offset="+itoa(offset)))
		times = append(times, page[0]["Timestamp"].(float64))
	}
	if !slices.Equal(times, []float64{1, 2, 3, 4, 5, 6}) {
		t.Fatalf("paged order = %v", times)
	}
	_, complete = auditStreamRecords(t, get(t, f.h, "/api/audit/DNS/stream?scope=all&countOnly=true"))
	if complete["total"].(float64) != 6 {
		t.Fatalf("count only = %v", complete)
	}
	// A type missing from one capture contributes nothing.
	if err := os.Remove(filepath.Join(f.b, "DNS.ncap.gz")); err != nil {
		t.Fatal(err)
	}
	records, complete = auditStreamRecords(t, get(t, f.h, "/api/audit/DNS/stream?scope=all"))
	if len(records) != 3 || complete["total"].(float64) != 3 {
		t.Fatalf("partial type: %d %v", len(records), complete)
	}
	meta := decodeBody(t, get(t, f.h, "/api/audit/Host/meta?scope=all"))
	if meta["recordCount"].(float64) != 4 || meta["filePath"] != nil || len(meta["captures"].([]any)) != 2 {
		t.Fatalf("meta = %v", meta)
	}
}

func TestMultiCaptureAlertsMergeAndPage(t *testing.T) {
	f := newMultiFixture(t)
	body := decodeBody(t, get(t, f.h, "/api/alerts?scope=all&offset=1&limit=2"))
	alerts := body["alerts"].([]any)
	if body["totalCount"].(float64) != 4 || len(alerts) != 2 {
		t.Fatalf("alerts page = %v", body)
	}
	if first, second := alerts[0].(map[string]any), alerts[1].(map[string]any); first["timestamp"].(float64) != 30 || second["timestamp"].(float64) != 20 ||
		captureIDs(first)[0] != f.idA || captureIDs(second)[0] != f.idB {
		t.Fatalf("alert order/attribution = %v", alerts)
	}
	body = decodeBody(t, get(t, f.h, "/api/alerts?scope=all&sort=asc&limit=1"))
	if a := body["alerts"].([]any); a[0].(map[string]any)["timestamp"].(float64) != 10 {
		t.Fatalf("asc = %v", a)
	}
	grouped := decodeBody(t, get(t, f.h, "/api/alerts/grouped?scope=all"))
	groups := grouped["groups"].([]any)
	if len(groups) != 1 || grouped["totalCount"].(float64) != 4 || grouped["groupCount"].(float64) != 1 {
		t.Fatalf("grouped = %v", grouped)
	}
	group := groups[0].(map[string]any)
	if group["count"].(float64) != 4 || group["firstSeen"].(float64) != 10 || group["lastSeen"].(float64) != 40 || len(captureIDs(group)) != 2 {
		t.Fatalf("group = %v", group)
	}
	for _, sample := range group["sampleAlerts"].([]any) {
		if len(captureIDs(sample.(map[string]any))) != 1 {
			t.Fatalf("sample attribution = %v", sample)
		}
	}
}

func TestMultiCaptureConnectionsPageAcrossSources(t *testing.T) {
	f := newMultiFixture(t)
	var ports []string
	for offset := 0; offset < 4; offset += 2 {
		body := decodeBody(t, get(t, f.h, "/api/connections?scope=all&limit=2&offset="+itoa(offset)))
		if body["totalCount"].(float64) != 4 {
			t.Fatalf("connections total = %v", body)
		}
		for _, row := range body["connections"].([]any) {
			ports = append(ports, row.(map[string]any)["srcPort"].(string))
		}
	}
	if !slices.Equal(ports, []string{"1", "2", "3", "4"}) {
		t.Fatalf("connection order = %v", ports)
	}
	body := decodeBody(t, get(t, f.h, "/api/connections?scope=all"))
	if len(body["connections"].([]any)) != 4 {
		t.Fatalf("unpaged connections = %v", body)
	}
}

func TestMultiCaptureSingleOnlyEndpoints(t *testing.T) {
	f := newMultiFixture(t)
	for _, target := range []string{"/api/logs/net.log?scope=all", "/api/timeline/meta?scope=all", "/api/audit/DNS/follow?scope=all", "/api/hosts?scope=all&mcpPage=true"} {
		w := get(t, f.h, target)
		body := decodeBody(t, w)
		if w.Code != http.StatusConflict || body["error"] != "single_capture_required" || body["message"] == "" {
			t.Fatalf("%s: %d %v", target, w.Code, body)
		}
	}
	// A row's own capture id selects it explicitly on a detail endpoint.
	if w := get(t, f.h, "/api/logs/net.log?scope="+f.idB); w.Code != 200 || w.Body.String() != "beta log" {
		t.Fatalf("explicit scope log: %d %s", w.Code, w.Body.String())
	}
	if w := get(t, f.h, "/api/logs/net.log?scope="+f.idA); w.Code != http.StatusNotFound {
		t.Fatalf("log of the other capture: %d", w.Code)
	}
	for target, status := range map[string]int{
		"/api/hosts?scope=unknown":                                              404,
		"/api/hosts?scope=" + f.idA + "&scope=unknown":                          404,
		"/api/hosts?scope=all&scope=" + f.idA:                                   400,
		"/api/hosts?scope=" + f.idA + "&sessionId=" + f.idA:                     409,
		"/api/hosts?scope=" + f.idA + "&scope=" + f.idB + "&inputFile=" + f.inA: 409,
	} {
		if w := get(t, f.h, target); w.Code != status {
			t.Fatalf("%s: %d %s", target, w.Code, w.Body.String())
		}
	}
	// Capture-independent routes ignore scope.
	if !scopeExempt("/api/status") || !scopeExempt("/api/yara/status") || !scopeExempt("/api/yara/rules/fixture.yar") {
		t.Fatal("status and YARA rule routes must ignore scope")
	}
}

func TestMultiCaptureDashboardAndCharts(t *testing.T) {
	f := newMultiFixture(t)
	stats := decodeBody(t, get(t, f.h, "/api/audit-stats?scope="+f.idA+"&scope="+f.idB))
	single := decodeBody(t, get(t, f.h, "/api/audit-stats?scope="+f.idA))
	if stats["totalRecords"].(float64) <= single["totalRecords"].(float64) {
		t.Fatalf("custom set should aggregate both captures: %v vs %v", stats, single)
	}
	chart := decodeBody(t, get(t, f.h, "/api/hosts/top-talkers?scope=all"))
	categories := chart["categories"].([]any)
	if len(categories) != 3 || categories[0] != "10.0.0.1" {
		t.Fatalf("chart categories = %v", categories)
	}
	packets := chart["series"].([]any)[0].(map[string]any)["data"].([]any)
	if packets[0].(map[string]any)["value"].(float64) != 12 {
		t.Fatalf("summed bar = %v", packets)
	}
	if len(chart["captures"].([]any)) != 2 {
		t.Fatalf("chart captures = %v", chart["captures"])
	}
}

func TestMultiCaptureServiceIsolation(t *testing.T) {
	root := t.TempDir()
	dirs := map[string]string{}
	for _, id := range []string{"mine", "theirs", "demo"} {
		dirs[id] = filepath.Join(root, id)
		if err := os.MkdirAll(dirs[id], 0o755); err != nil {
			t.Fatal(err)
		}
		writeTimelineAuditFile(t, dirs[id], "Host", types.Type_NC_Host, []proto.Message{&types.Host{Addr: "192.0.2." + map[string]string{"mine": "1", "theirs": "2", "demo": "3"}[id], NumPackets: 1}})
	}
	manager := NewSessionManager(10, 60, 10)
	manager.AddSession(&SessionInfo{SessionID: "mine", InputFile: "/up/mine.pcap", InputFilename: "mine.pcap", OutputDir: dirs["mine"], Status: StatusCompleted, visitorHash: testVisitorHash("a")})
	manager.AddSession(&SessionInfo{SessionID: "theirs", InputFile: "/up/theirs.pcap", InputFilename: "theirs.pcap", OutputDir: dirs["theirs"], Status: StatusCompleted, visitorHash: testVisitorHash("b")})
	manager.AddSession(&SessionInfo{SessionID: "demo", InputFile: "/pcaps/demo.pcap", InputFilename: "demo.pcap", OutputDir: dirs["demo"], Status: StatusCompleted, IsPreloaded: true})
	s := &Server{isServiceMode: true, sessionManager: manager}
	h := multiTestRouter(s)
	visitor := func(r *http.Request) { setTestVisitor(r, "a") }

	w := get(t, h, "/api/hosts?scope=all", visitor)
	body := decodeBody(t, w)
	if w.Code != 200 || strings.Contains(w.Body.String(), "192.0.2.2") || strings.Contains(w.Body.String(), "theirs") || len(body["hosts"].([]any)) != 2 {
		t.Fatalf("scope=all leaked or missed a capture: %d %s", w.Code, w.Body.String())
	}
	for target, status := range map[string]int{
		"/api/hosts?scope=mine&scope=theirs":      403,
		"/api/hosts?scope=theirs":                 403,
		"/api/hosts?scope=mine&scope=theirs.pcap": 404, // filenames only match own sessions
		"/api/hosts?scope=mine&scope=demo":        200,
	} {
		w := get(t, h, target, visitor)
		if w.Code != status || strings.Contains(w.Body.String(), "192.0.2.2") {
			t.Fatalf("%s: %d %s", target, w.Code, w.Body.String())
		}
	}
	// The owner sees its upload in its own aggregate.
	w = get(t, h, "/api/hosts?scope=all", func(r *http.Request) { setTestVisitor(r, "b") })
	if !strings.Contains(w.Body.String(), "192.0.2.2") || strings.Contains(w.Body.String(), "192.0.2.1") {
		t.Fatalf("owner aggregate: %s", w.Body.String())
	}
}

func TestMultiCaptureRoutesAreRegistered(t *testing.T) {
	data, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	direct, err := os.ReadFile("routes_direct.go")
	if err != nil {
		t.Fatal(err)
	}
	registered := string(data) + string(direct)
	for pattern := range multiCaptureMergers {
		if !strings.Contains(registered, `s.handleAPI(mux, "`+pattern+`"`) {
			t.Errorf("multi-capture merger for unregistered route %s", pattern)
		}
	}
}
