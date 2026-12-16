package webui

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dreadl0ck/netcap/internal/evidence"
	"github.com/dreadl0ck/netcap/internal/rules"
	"github.com/dreadl0ck/netcap/types"
)

// fakeLivePart writes the files a live helper publishes: a checkpoint, a
// commit record and one alert naming the part.
func fakeLivePart(t *testing.T, out string, part int) {
	t.Helper()
	first, last := int64(1e9), int64(3e9)
	manifest := evidence.CaptureManifest{Version: 1, RunID: fmt.Sprint("run-", part), Status: "running", IngressPackets: 400, AdmittedPackets: 400, CapturedBytes: 4096, FirstNs: &first, LastNs: &last}
	drops := uint64(3)
	manifest.KernelDrops = &drops
	data, _ := json.Marshal(manifest)
	if err := os.WriteFile(filepath.Join(out, "capture-manifest.json"), data, 0o600); err != nil {
		t.Error(err)
	}
	if err := os.WriteFile(filepath.Join(out, "DNS.ncap.gz.commit.json"), []byte(`{"version":1,"generation":"g","bytes":10,"records":5,"closed":false}`), 0o600); err != nil {
		t.Error(err)
	}
	writer, err := rules.NewFileAlertWriter(out)
	if err == nil {
		err = writer.WriteAlert(&types.Alert{Name: fmt.Sprint("part-", part), RuleName: "fixture", Timestamp: int64(part)})
		err = errorsJoin(err, writer.Close())
	}
	if err != nil {
		t.Error(err)
	}
}

func errorsJoin(a, b error) error {
	if a != nil {
		return a
	}
	return b
}

type continuousFixture struct {
	s       *Server
	nic     string
	mu      sync.Mutex
	started int
	args    [][]string
	grow    map[int]chan struct{} // closing grows that part past partMB
}

func newContinuousFixture(t *testing.T) *continuousFixture {
	t.Helper()
	interfaces, err := liveInterfaces()
	if err != nil || len(interfaces) == 0 {
		t.Skip("no interface discovery available")
	}
	f := &continuousFixture{nic: interfaces[0].Name, grow: map[int]chan struct{}{}}
	t.Setenv("NC_LIVE_INTERFACES", f.nic)
	f.s = NewServer("127.0.0.1:0", t.TempDir(), nil, "", false, false, false, nil, nil, false)
	f.s.liveRotationPoll = 10 * time.Millisecond
	f.s.liveRunner = func(ctx context.Context, args []string, out string) (func() error, error) {
		f.mu.Lock()
		f.started++
		part := f.started
		f.args = append(f.args, args)
		grow := f.channel(part)
		f.mu.Unlock()
		fakeLivePart(t, out, part)
		go func() {
			select {
			case <-grow:
				// A sparse file is enough for the size check.
				if file, err := os.Create(filepath.Join(out, "live.pcapng")); err == nil {
					_ = file.Truncate(17 << 20)
					file.Close()
				}
			case <-ctx.Done():
			}
		}()
		return func() error { <-ctx.Done(); return nil }, nil
	}
	t.Cleanup(func() { _ = f.s.Stop(context.Background()) })
	return f
}

func (f *continuousFixture) channel(part int) chan struct{} {
	if f.grow[part] == nil {
		f.grow[part] = make(chan struct{})
	}
	return f.grow[part]
}

func (f *continuousFixture) release(part int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	close(f.channel(part))
}

func (f *continuousFixture) await(t *testing.T, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ready() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (f *continuousFixture) start(t *testing.T, body string) string {
	t.Helper()
	w := httptest.NewRecorder()
	f.s.handleOwnedLiveCapture(w, httptest.NewRequest(http.MethodPost, "/api/live-capture", strings.NewReader(fmt.Sprintf(body, f.nic))))
	if w.Code != http.StatusAccepted {
		t.Fatalf("continuous admission: %d %s", w.Code, w.Body)
	}
	var started struct {
		ID         string `json:"session_id"`
		Continuous bool   `json:"continuous"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &started); err != nil || !started.Continuous {
		t.Fatal(w.Body.String(), err)
	}
	return started.ID
}

func (f *continuousFixture) parts(id string) []ownedLiveCapture {
	f.s.mu.RLock()
	defer f.s.mu.RUnlock()
	var parts []ownedLiveCapture
	for _, part := range f.s.liveSessions[id].Parts {
		parts = append(parts, *part)
	}
	return parts
}

func TestContinuousLiveRotatesCapsAndStops(t *testing.T) {
	t.Run("default", func(t *testing.T) { checkLiveRotation(t, false) })
	t.Run("transaction", func(t *testing.T) { checkLiveRotation(t, true) })
}

func checkLiveRotation(t *testing.T, enabled bool) {
	f := newContinuousFixture(t)
	if enabled {
		f.s.runtimeConfig = &RuntimeConfig{LiveHTTPContext: true}
	}
	if w := httptest.NewRecorder(); true {
		f.s.handleOwnedLiveCapture(w, httptest.NewRequest(http.MethodPost, "/api/live-capture", strings.NewReader(fmt.Sprintf(`{"interface":%q,"continuous":true,"partMB":64,"totalMB":32}`, f.nic))))
		if w.Code != http.StatusBadRequest {
			t.Fatal("totalMB below partMB was accepted")
		}
	}
	id := f.start(t, `{"interface":%q,"continuous":true,"partMB":16,"totalMB":40,"retentionMB":2}`)
	for part := 1; part <= 4; part++ {
		f.await(t, func() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.started >= part })
		f.release(part)
	}
	f.await(t, func() bool { parts := f.parts(id); return parts[len(parts)-1].Part == 5 })
	f.mu.Lock()
	args := f.args[0]
	for i, command := range f.args {
		if !enabled {
			if slices.Contains(command, "-http-exchange-ids=true") {
				t.Error("unexpected exchange IDs on default capture")
			}
			continue
		}
		if !slices.Contains(command, "-incremental-http=true") || !slices.Contains(command, "-http-exchange-ids=true") ||
			slices.Contains(command, "-local-reassembly-page-loss=true") || slices.Contains(command, "-local-retained-payload-loss=true") {
			t.Errorf("invalid transaction capture flags on part %d", i+1)
		}
	}
	f.mu.Unlock()
	if !slices.Contains(args, "-live-flush-interval=2s") || !slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(a, "-rules=") }) {
		t.Fatalf("live helper lacks flush interval or rules: %v", args)
	}
	parts := f.parts(id)
	running := parts[len(parts)-1]
	if running.Completed || !running.Continuous || running.Part != 5 {
		t.Fatalf("running part: %+v", running)
	}
	rulesData, err := os.ReadFile(filepath.Join(running.Output, "live-rules.yml"))
	if err != nil || strings.Contains(string(rulesData), "after_type") || !strings.Contains(string(rulesData), "Tracked host activity") {
		t.Fatal("live rules file", err)
	}

	// Offline analysis is not blocked and the running part is listed and selectable.
	if err := f.s.enqueueAnalysis(&AnalysisJob{InputFile: "offline-beside-live"}, false); err != nil {
		t.Fatal("offline analysis refused during continuous capture:", err)
	}
	listed := httptest.NewRecorder()
	f.s.handleInputFiles(listed, httptest.NewRequest(http.MethodGet, "/api/files/input", nil))
	if !strings.Contains(listed.Body.String(), "Live "+f.nic+" · part 5") {
		t.Fatalf("running part not listed: %s", listed.Body)
	}
	status := httptest.NewRecorder()
	f.s.handleOwnedLiveCapture(status, httptest.NewRequest(http.MethodGet, "/api/live-capture?sessionId="+id, nil))
	var view struct {
		Capture  ownedLiveCapture  `json:"capture"`
		Sessions []liveSessionView `json:"sessions"`
	}
	if err := json.Unmarshal(status.Body.Bytes(), &view); err != nil || view.Capture.Part != 5 || len(view.Sessions) != 1 || view.Sessions[0].Current != running.SessionID {
		t.Fatalf("session status: %s", status.Body)
	}
	if view.Capture.Packets == nil || *view.Capture.Packets != 400 || view.Capture.Drops == nil || *view.Capture.Drops != 3 || view.Capture.RecordCounts["DNS"] != 5 || view.Capture.PacketsPerSecond <= 0 {
		t.Fatalf("running part counters: %+v", view.Capture)
	}

	// The disk cap keeps at most two 17 MiB parts within 40 MiB, never the running one.
	f.await(t, func() bool {
		f.s.mu.RLock()
		defer f.s.mu.RUnlock()
		return f.s.liveSessions[id].Deleted >= 2
	})
	for _, part := range f.parts(id) {
		if part.Part < 3 {
			t.Fatalf("oldest part %d survived the cap", part.Part)
		}
	}
	if _, err := os.Stat(livePartDir(filepath.Dir(running.Output), 1)); !os.IsNotExist(err) {
		t.Fatal("deleted part output remains", err)
	}

	stop := httptest.NewRecorder()
	f.s.handleStopCapture(stop, httptest.NewRequest(http.MethodPost, "/api/stop-capture?sessionId="+id, nil))
	if stop.Code != http.StatusOK {
		t.Fatalf("stop: %d %s", stop.Code, stop.Body)
	}
	f.s.wg.Wait()
	f.s.mu.RLock()
	session := f.s.liveSessions[id]
	completed, failure := session.Completed, session.Error
	f.s.mu.RUnlock()
	if !completed || failure != "" {
		t.Fatalf("session did not stop cleanly: %v %q", completed, failure)
	}
	for _, part := range f.parts(id) {
		if !part.Completed || part.Error != "" {
			t.Fatalf("part %d: %+v", part.Part, part)
		}
	}
	deleted := httptest.NewRecorder()
	f.s.handleOwnedLiveCapture(deleted, httptest.NewRequest(http.MethodDelete, "/api/live-capture?sessionId="+id, nil))
	if deleted.Code != http.StatusOK || len(f.s.liveInputs) != 0 {
		t.Fatalf("delete session: %d %s", deleted.Code, deleted.Body)
	}
	if _, err := os.Stat(filepath.Dir(running.Output)); !os.IsNotExist(err) {
		t.Fatal("session output remains", err)
	}
}

func TestContinuousLiveRotatesOnPartDuration(t *testing.T) {
	f := newContinuousFixture(t)
	f.s.livePartDuration = 30 * time.Millisecond
	id := f.start(t, `{"interface":%q,"continuous":true}`)
	f.await(t, func() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.started >= 3 })
	f.s.mu.RLock()
	session := f.s.liveSessions[id]
	request := session.Request
	f.s.mu.RUnlock()
	if request.PartMinutes != 15 || request.PartMB != 512 || request.TotalMB != 4096 || request.RetentionMB != 512 {
		t.Fatalf("continuous defaults: %+v", request)
	}
	f.s.mu.Lock()
	stop := f.s.stopCapture
	f.s.mu.Unlock()
	stop()
	f.s.wg.Wait()
	if parts := f.parts(id); len(parts) < 3 || !parts[0].Completed {
		t.Fatalf("parts: %+v", parts)
	}
}

type sseEvent struct{ id, event, data string }

func readSSE(t *testing.T, url string) (<-chan sseEvent, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("stream status %d", response.StatusCode)
	}
	events := make(chan sseEvent, 64)
	go func() {
		defer close(events)
		defer response.Body.Close()
		scanner := bufio.NewScanner(response.Body)
		var event sseEvent
		for scanner.Scan() {
			line := scanner.Text()
			switch {
			case line == "":
				if event.event != "heartbeat" {
					events <- event
				}
				event = sseEvent{}
			case strings.HasPrefix(line, "id: "):
				event.id = line[4:]
			case strings.HasPrefix(line, "event: "):
				event.event = line[7:]
			case strings.HasPrefix(line, "data: "):
				event.data = line[6:]
			}
		}
	}()
	return events, cancel
}

func nextSSE(t *testing.T, events <-chan sseEvent) sseEvent {
	t.Helper()
	select {
	case event, ok := <-events:
		if !ok {
			t.Fatal("stream closed")
		}
		return event
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for a stream event")
	}
	return sseEvent{}
}

func TestLiveAlertStreamFollowsPartsAndStartsNow(t *testing.T) {
	f := newContinuousFixture(t)
	id := f.start(t, `{"interface":%q,"continuous":true,"partMB":16,"totalMB":1024}`)
	server := httptest.NewServer(http.HandlerFunc(f.s.handleAlertsStream))
	defer server.Close()

	// from=now skips part 1's existing alert and follows the rotation.
	now, stopNow := readSSE(t, server.URL+"/api/alerts/stream?from=now&liveSource="+id)
	defer stopNow()
	if event := nextSSE(t, now); event.event != "connected" || !strings.Contains(event.data, `"part":1`) {
		t.Fatalf("connected: %+v", event)
	}
	f.release(1)
	if event := nextSSE(t, now); event.event != "part" || !strings.Contains(event.data, `"part":2`) || !strings.HasPrefix(event.id, "p2.") {
		t.Fatalf("expected part switch, got %+v", event)
	}
	if event := nextSSE(t, now); event.event != "alert" || !strings.Contains(event.data, `"name":"part-2"`) {
		t.Fatalf("expected part 2 alert, got %+v", event)
	}

	// From the start every part is replayed in order with part-qualified cursors.
	all, stopAll := readSSE(t, server.URL+"/api/alerts/stream?liveSource="+id)
	defer stopAll()
	nextSSE(t, all)
	first := nextSSE(t, all)
	if first.event != "alert" || !strings.Contains(first.data, `"name":"part-1"`) || !strings.HasPrefix(first.id, "p1.") {
		t.Fatalf("first replayed alert: %+v", first)
	}
	if event := nextSSE(t, all); event.event != "part" {
		t.Fatalf("expected part switch, got %+v", event)
	}
	if event := nextSSE(t, all); event.event != "alert" || !strings.Contains(event.data, `"name":"part-2"`) {
		t.Fatalf("expected part 2 alert, got %+v", event)
	}

	// A part cursor resumes after that alert.
	resumed, stopResumed := readSSE(t, server.URL+"/api/alerts/stream?liveSource="+id+"&cursor="+first.id)
	defer stopResumed()
	nextSSE(t, resumed)
	if event := nextSSE(t, resumed); event.event != "part" {
		t.Fatalf("resume replayed part 1: %+v", event)
	}
	stopNow()
	stopAll()
	stopResumed()
}

func TestLiveStatsServeCheckpointCounters(t *testing.T) {
	f := newContinuousFixture(t)
	id := f.start(t, `{"interface":%q,"continuous":true}`)
	f.await(t, func() bool { return len(f.parts(id)) == 1 })
	stats := httptest.NewRecorder()
	f.s.handleStats(stats, httptest.NewRequest(http.MethodGet, "/api/stats?sessionId="+id, nil))
	var response StatsResponse
	if err := json.Unmarshal(stats.Body.Bytes(), &response); err != nil || response.Live == nil || response.Live.Packets != 400 || response.Live.KernelDrops == nil ||
		*response.Live.KernelDrops != 3 || response.Live.CapturedBytes != 4096 || response.ProcessingStats.PacketsProcessed != 400 || response.Live.PacketsPerSecond != 200 {
		t.Fatalf("stats: %s", stats.Body)
	}
	audit := httptest.NewRecorder()
	f.s.handleAuditStats(audit, httptest.NewRequest(http.MethodGet, "/api/audit-stats?sessionId="+id, nil))
	var auditStats AuditStatsResponse
	if err := json.Unmarshal(audit.Body.Bytes(), &auditStats); err != nil || auditStats.Live == nil || auditStats.Live.RecordCounts["DNS"] != 5 {
		t.Fatalf("audit stats: %s", audit.Body)
	}
	status := httptest.NewRecorder()
	f.s.handleStatus(status, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if strings.Contains(status.Body.String(), `"isLiveMode":true`) {
		t.Fatal("an unselected live capture switched the server into live mode")
	}
}

// The live rules file is loadable by the helper's engine.
func TestLiveRulesFileLoadsInCaptureEngine(t *testing.T) {
	config, err := rules.LoadEmbeddedRules()
	if err != nil {
		t.Fatal(err)
	}
	config.Rules = append(config.Rules, &rules.Rule{Name: "joined", Type: "DNS", Expression: "true", Severity: "low", Enabled: true, Sequence: &rules.Sequence{AfterType: "TCP"}})
	s := &Server{}
	out := t.TempDir()
	args, exclusive, err := s.liveDetectionArgs(&jobSettings{Rules: config}, out, "en0")
	if err != nil || exclusive || len(args) != 1 {
		t.Fatal(args, exclusive, err)
	}
	path := strings.TrimPrefix(args[0], "-rules=")
	engine, err := rules.NewEngine(path, discardAlerts{})
	if err != nil {
		t.Fatal("helper would reject the live rules:", err)
	}
	stats := engine.GetStats()
	enabled := 0
	for _, rule := range config.Rules {
		if rule.Enabled && rule.Name != "joined" {
			enabled++
		}
	}
	if stats["enabled_rules"] != enabled {
		t.Fatalf("live engine has %v enabled rules, want %d", stats["enabled_rules"], enabled)
	}
}
